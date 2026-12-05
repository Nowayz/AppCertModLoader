#include "krunkhook/krunk.hpp"

#include <Windows.h>
#include <winternl.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace krunk {
namespace {

constexpr std::size_t kMaximumHooks = 8U;
constexpr std::size_t kMaximumInstructionLength = 15U;
constexpr std::size_t kAbsoluteJumpLength = 14U;

struct HookRecord {
    std::atomic<void*> function{nullptr};
    std::atomic<void*> hookFunction{nullptr};
    std::atomic<void*> trampoline{nullptr};
    std::atomic<bool> enabled{false};
    std::uint8_t originalByte = 0U;
};

std::array<HookRecord, kMaximumHooks> g_hooks{};
SRWLOCK g_hookLock = SRWLOCK_INIT;
std::atomic<void*> g_handler{nullptr};

class ExclusiveLock final {
public:
    ExclusiveLock() noexcept { AcquireSRWLockExclusive(&g_hookLock); }
    ~ExclusiveLock() { ReleaseSRWLockExclusive(&g_hookLock); }
    ExclusiveLock(const ExclusiveLock&) = delete;
    ExclusiveLock& operator=(const ExclusiveLock&) = delete;
};

bool IsLegacyPrefix(const std::uint8_t value) noexcept {
    switch (value) {
        case 0xF0U:
        case 0xF2U:
        case 0xF3U:
        case 0x2EU:
        case 0x36U:
        case 0x3EU:
        case 0x26U:
        case 0x64U:
        case 0x65U:
        case 0x66U:
        case 0x67U:
            return true;
        default:
            return false;
    }
}

bool AddLength(std::size_t& length, const std::size_t extra, const std::size_t available) noexcept {
    if (extra > available || length > available - extra ||
        length + extra > kMaximumInstructionLength) {
        return false;
    }
    length += extra;
    return true;
}

bool ConsumeModRm(
    const std::uint8_t* code,
    const std::size_t available,
    std::size_t& length,
    const bool addressOverride,
    const bool rejectRipRelative) noexcept {
    if (!AddLength(length, 1U, available)) {
        return false;
    }
    const std::uint8_t modRm = code[length - 1U];
    const std::uint8_t mod = static_cast<std::uint8_t>(modRm >> 6U);
    const std::uint8_t rm = static_cast<std::uint8_t>(modRm & 7U);
    if (mod == 3U) {
        return true;
    }

    if (!addressOverride && mod == 0U && rm == 5U && rejectRipRelative) {
        return false;
    }

    if (rm == 4U) {
        if (!AddLength(length, 1U, available)) {
            return false;
        }
        const std::uint8_t sib = code[length - 1U];
        const std::uint8_t base = static_cast<std::uint8_t>(sib & 7U);
        if (mod == 0U && base == 5U) {
            return AddLength(length, 4U, available);
        }
    }

    if (mod == 0U && rm == 5U) {
        return AddLength(length, 4U, available);
    }
    if (mod == 1U) {
        return AddLength(length, 1U, available);
    }
    if (mod == 2U) {
        return AddLength(length, 4U, available);
    }
    return true;
}

LONG WINAPI ExceptionHandler(EXCEPTION_POINTERS* information) noexcept {
    if (information == nullptr || information->ExceptionRecord == nullptr ||
        information->ContextRecord == nullptr ||
        information->ExceptionRecord->ExceptionCode != EXCEPTION_PRIV_INSTRUCTION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

#if defined(_M_X64)
    void* const instruction = reinterpret_cast<void*>(information->ContextRecord->Rip);
#else
#error KrunkHook is only built for x64 in this project
#endif
    for (auto& hook : g_hooks) {
        if (hook.function.load(std::memory_order_acquire) != instruction) {
            continue;
        }

        // A disabled record remains as a tombstone. A processor may have
        // raised HLT immediately before the original byte was restored; retry
        // that same RIP now rather than allowing the stale exception to escape.
        if (!hook.enabled.load(std::memory_order_acquire)) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        void* const detour = hook.hookFunction.load(std::memory_order_acquire);
        if (detour == nullptr) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if (!hook.enabled.load(std::memory_order_acquire)) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        information->ContextRecord->Rip = reinterpret_cast<DWORD64>(detour);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool EnsureHandler() noexcept {
    if (g_handler.load(std::memory_order_acquire) != nullptr) {
        return true;
    }
    void* const added = AddVectoredExceptionHandler(1U, ExceptionHandler);
    if (added == nullptr) {
        return false;
    }
    void* expected = nullptr;
    if (!g_handler.compare_exchange_strong(
            expected, added, std::memory_order_release, std::memory_order_acquire)) {
        (void)RemoveVectoredExceptionHandler(added);
    }
    return true;
}

void DelayTrampolineReclamation() noexcept {
    using NtDelayExecutionFn = NTSTATUS(NTAPI*)(BOOLEAN, PLARGE_INTEGER);

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const FARPROC exported =
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtDelayExecution");
    NtDelayExecutionFn delayExecution = nullptr;
    static_assert(sizeof(delayExecution) == sizeof(exported));
    std::memcpy(&delayExecution, &exported, sizeof(delayExecution));
    if (delayExecution == nullptr) {
        return;
    }

    LARGE_INTEGER interval{};
    interval.QuadPart = -1LL;  // One 100 ns relative-time unit.
    (void)delayExecution(FALSE, &interval);
}

bool QueryExecutableBytes(void* function, const std::size_t count) noexcept {
    MEMORY_BASIC_INFORMATION memory{};
    if (VirtualQuery(function, &memory, sizeof(memory)) != sizeof(memory) ||
        memory.State != MEM_COMMIT ||
        (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0U) {
        return false;
    }
    switch (memory.Protect & 0xFFU) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            break;
        default:
            return false;
    }
    const auto base = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
    const auto address = reinterpret_cast<std::uintptr_t>(function);
    return address >= base && count <= memory.RegionSize &&
           address - base <= memory.RegionSize - count;
}

void* MakeTrampoline(void* function, const std::size_t instructionLength) noexcept {
    const std::size_t allocationSize = instructionLength + kAbsoluteJumpLength;
    void* const trampoline = VirtualAlloc(
        nullptr, allocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (trampoline == nullptr) {
        return nullptr;
    }

    auto* const bytes = static_cast<std::uint8_t*>(trampoline);
    std::memcpy(bytes, function, instructionLength);
    bytes[instructionLength] = 0xFFU;
    bytes[instructionLength + 1U] = 0x25U;
    const std::uint32_t zeroDisplacement = 0U;
    std::memcpy(bytes + instructionLength + 2U, &zeroDisplacement, sizeof(zeroDisplacement));
    const auto continuation = reinterpret_cast<std::uintptr_t>(function) + instructionLength;
    std::memcpy(bytes + instructionLength + 6U, &continuation, sizeof(continuation));

    DWORD previousProtection = 0U;
    if (VirtualProtect(
            trampoline, allocationSize, PAGE_EXECUTE_READ, &previousProtection) == FALSE) {
        (void)VirtualFree(trampoline, 0U, MEM_RELEASE);
        return nullptr;
    }
    if (FlushInstructionCache(GetCurrentProcess(), trampoline, allocationSize) == FALSE) {
        (void)VirtualFree(trampoline, 0U, MEM_RELEASE);
        return nullptr;
    }
    return trampoline;
}

HookRecord* FindByFunction(void* function) noexcept {
    for (auto& hook : g_hooks) {
        if (hook.function.load(std::memory_order_acquire) == function) {
            return &hook;
        }
    }
    return nullptr;
}

HookRecord* FindEmptyRecord() noexcept {
    for (auto& hook : g_hooks) {
        if (hook.function.load(std::memory_order_acquire) == nullptr) {
            return &hook;
        }
    }
    return nullptr;
}

}  // namespace

namespace detail {

std::size_t DecodeFirstInstructionLength(
    const std::uint8_t* code,
    const std::size_t available) noexcept {
    if (code == nullptr || available == 0U) {
        return 0U;
    }

    std::size_t length = 0U;
    bool operand16 = false;
    bool addressOverride = false;
    bool rexW = false;
    bool prefixF3 = false;
    while (length < available && length < kMaximumInstructionLength &&
           IsLegacyPrefix(code[length])) {
        operand16 = operand16 || code[length] == 0x66U;
        addressOverride = addressOverride || code[length] == 0x67U;
        prefixF3 = prefixF3 || code[length] == 0xF3U;
        ++length;
    }
    if (length < available && (code[length] & 0xF0U) == 0x40U) {
        rexW = (code[length] & 0x08U) != 0U;
        ++length;
    }
    if (length >= available || length >= kMaximumInstructionLength) {
        return 0U;
    }

    const std::uint8_t opcode = code[length++];
    if ((opcode >= 0x50U && opcode <= 0x5FU) || opcode == 0x90U ||
        opcode == 0x9CU || opcode == 0x9DU) {
        return length;
    }
    if (opcode == 0x6AU) {
        return AddLength(length, 1U, available) ? length : 0U;
    }
    if (opcode == 0x68U) {
        return AddLength(length, operand16 ? 2U : 4U, available) ? length : 0U;
    }
    if (opcode >= 0xB8U && opcode <= 0xBFU) {
        const std::size_t immediate = rexW ? 8U : (operand16 ? 2U : 4U);
        return AddLength(length, immediate, available) ? length : 0U;
    }

    if (opcode == 0x0FU) {
        if (!AddLength(length, 1U, available)) {
            return 0U;
        }
        const std::uint8_t secondOpcode = code[length - 1U];
        if (prefixF3 && secondOpcode == 0x1EU && length < available &&
            code[length] == 0xFAU) {
            return length + 1U;  // ENDBR64
        }
        if (secondOpcode == 0x1FU &&
            ConsumeModRm(code, available, length, addressOverride, false)) {
            return length;  // Multi-byte NOP has no address-dependent semantics.
        }
        return 0U;
    }

    bool hasModRm = false;
    std::size_t immediateLength = 0U;
    switch (opcode) {
        case 0x80U:
        case 0x83U:
        case 0xC0U:
        case 0xC1U:
        case 0xC6U:
            hasModRm = true;
            immediateLength = 1U;
            break;
        case 0x69U:
        case 0x81U:
        case 0xC7U:
            hasModRm = true;
            immediateLength = operand16 ? 2U : 4U;
            break;
        case 0x6BU:
            hasModRm = true;
            immediateLength = 1U;
            break;
        case 0x84U:
        case 0x85U:
        case 0x86U:
        case 0x87U:
        case 0x88U:
        case 0x89U:
        case 0x8AU:
        case 0x8BU:
        case 0x8DU:
        case 0x8FU:
        case 0xD1U:
        case 0xD3U:
        case 0xFEU:
            hasModRm = true;
            break;
        default:
            return 0U;
    }
    if (!hasModRm ||
        !ConsumeModRm(code, available, length, addressOverride, true) ||
        !AddLength(length, immediateLength, available)) {
        return 0U;
    }
    return length;
}

}  // namespace detail

HookStatus Hook(void* function, void* hookFunction) noexcept {
    if (function == nullptr || hookFunction == nullptr) {
        return HookStatus::invalid_argument;
    }
    const ExclusiveLock lock;
    HookRecord* record = FindByFunction(function);
    if (record != nullptr) {
        if (record->enabled.load(std::memory_order_acquire)) {
            return HookStatus::hook_already_exists;
        }
        if (record->hookFunction.load(std::memory_order_acquire) !=
            hookFunction) {
            return HookStatus::hook_already_exists;
        }
    }
    if (!EnsureHandler()) {
        return HookStatus::handler_install_failed;
    }
    if (!QueryExecutableBytes(function, kMaximumInstructionLength)) {
        return HookStatus::target_not_executable;
    }

    const auto* const code = static_cast<const std::uint8_t*>(function);
    const std::size_t instructionLength =
        detail::DecodeFirstInstructionLength(code, kMaximumInstructionLength);
    if (instructionLength == 0U) {
        return HookStatus::unsupported_first_instruction;
    }
    void* trampoline = record == nullptr
                           ? nullptr
                           : record->trampoline.load(std::memory_order_acquire);
    const bool allocatedTrampoline = trampoline == nullptr;
    if (allocatedTrampoline) {
        trampoline = MakeTrampoline(function, instructionLength);
        if (trampoline == nullptr) {
            return HookStatus::trampoline_allocation_failed;
        }
    }

    const bool newRecord = record == nullptr;
    if (newRecord) {
        record = FindEmptyRecord();
        if (record == nullptr) {
            if (allocatedTrampoline) {
                (void)VirtualFree(trampoline, 0U, MEM_RELEASE);
            }
            return HookStatus::hook_capacity_exhausted;
        }
        record->originalByte = code[0];
        record->hookFunction.store(hookFunction, std::memory_order_relaxed);
        record->trampoline.store(trampoline, std::memory_order_relaxed);
        record->enabled.store(true, std::memory_order_relaxed);
        record->function.store(function, std::memory_order_release);
    } else {
        if (allocatedTrampoline) {
            record->trampoline.store(trampoline, std::memory_order_release);
        }
        record->enabled.store(true, std::memory_order_release);
    }

    DWORD oldProtection = 0U;
    if (VirtualProtect(function, 1U, PAGE_EXECUTE_READWRITE, &oldProtection) == FALSE) {
        record->enabled.store(false, std::memory_order_release);
        if (newRecord) {
            record->function.store(nullptr, std::memory_order_release);
            record->hookFunction.store(nullptr, std::memory_order_relaxed);
        }
        if (allocatedTrampoline) {
            record->trampoline.store(nullptr, std::memory_order_release);
            (void)VirtualFree(trampoline, 0U, MEM_RELEASE);
        }
        return HookStatus::patch_protection_failed;
    }
    *static_cast<volatile std::uint8_t*>(function) = 0xF4U;
    (void)FlushInstructionCache(GetCurrentProcess(), function, 1U);
    DWORD ignoredProtection = 0U;
    (void)VirtualProtect(function, 1U, oldProtection, &ignoredProtection);
    return HookStatus::success;
}

void* TrampolineByHook(void* hookFunction) noexcept {
    for (auto& hook : g_hooks) {
        if (hook.hookFunction.load(std::memory_order_acquire) == hookFunction &&
            hook.function.load(std::memory_order_acquire) != nullptr) {
            return hook.trampoline.load(std::memory_order_acquire);
        }
    }
    return nullptr;
}

void* TrampolineByFunction(void* function) noexcept {
    HookRecord* const hook = FindByFunction(function);
    return hook == nullptr ? nullptr : hook->trampoline.load(std::memory_order_acquire);
}

void Unhook(void* function) noexcept {
    if (function == nullptr) {
        return;
    }
    const ExclusiveLock lock;
    HookRecord* const hook = FindByFunction(function);
    if (hook == nullptr ||
        !hook->enabled.load(std::memory_order_acquire)) {
        return;
    }

    DWORD oldProtection = 0U;
    if (VirtualProtect(function, 1U, PAGE_EXECUTE_READWRITE, &oldProtection) == FALSE) {
        return;
    }
    // Stop the VEH from admitting new detours before restoring the HLT byte.
    // A stale HLT exception will find this disabled tombstone and retry the
    // original RIP after the byte below has been restored.
    hook->enabled.store(false, std::memory_order_release);
    *static_cast<volatile std::uint8_t*>(function) = hook->originalByte;
    (void)FlushInstructionCache(GetCurrentProcess(), function, 1U);
    DWORD ignoredProtection = 0U;
    (void)VirtualProtect(function, 1U, oldProtection, &ignoredProtection);

    DelayTrampolineReclamation();
    void* const trampoline =
        hook->trampoline.exchange(nullptr, std::memory_order_acq_rel);
    if (trampoline != nullptr) {
        (void)VirtualFree(trampoline, 0U, MEM_RELEASE);
    }
}

void ClearHooks() noexcept {
    std::array<void*, kMaximumHooks> functions{};
    std::size_t count = 0U;
    for (auto& hook : g_hooks) {
        void* const function = hook.function.load(std::memory_order_acquire);
        if (function != nullptr && count < functions.size()) {
            functions[count++] = function;
        }
    }
    for (std::size_t index = 0U; index < count; ++index) {
        Unhook(functions[index]);
    }
}

}  // namespace krunk
