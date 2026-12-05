#include "dll/create_process_hook.hpp"

#include "common/native_api.hpp"
#include "common/target_filter.hpp"
#include "dll/remote_patcher.hpp"
#include "krunkhook/krunk.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>
#include <winternl.h>

namespace rsl {
namespace {

using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(
    HANDLE threadHandle,
    THREADINFOCLASS informationClass,
    PVOID information,
    ULONG informationLength,
    PULONG returnLength);
using NtResumeThreadFn = NTSTATUS(NTAPI*)(
    HANDLE threadHandle,
    PULONG previousSuspendCount);

constexpr DWORD kAppCertProcessCreationQuery = 1U;
constexpr PROCESSINFOCLASS kProcessHandleInformation =
    static_cast<PROCESSINFOCLASS>(51);
constexpr ACCESS_MASK kPatchProcessAccess =
    PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
    PROCESS_VM_READ | PROCESS_VM_WRITE;
constexpr std::size_t kInitialHandleSnapshotBytes = 64U * 1024U;
constexpr std::size_t kMaximumHandleSnapshotBytes = 16U * 1024U * 1024U;
constexpr unsigned int kMaximumHandleSnapshotAttempts = 4U;
constexpr NTSTATUS kStatusInfoLengthMismatch =
    static_cast<NTSTATUS>(0xC0000004UL);

struct NativeThreadBasicInformation {
    NTSTATUS exitStatus;
    PVOID tebBaseAddress;
    CLIENT_ID clientId;
    ULONG_PTR affinityMask;
    LONG priority;
    LONG basePriority;
};

struct NativeProcessBasicInformation {
    NTSTATUS exitStatus;
    PVOID pebBaseAddress;
    ULONG_PTR affinityMask;
    LONG basePriority;
    ULONG_PTR processId;
    ULONG_PTR inheritedProcessId;
};

struct NativeProcessHandleTableEntryInformation {
    HANDLE handleValue;
    ULONG_PTR handleCount;
    ULONG_PTR pointerCount;
    ACCESS_MASK grantedAccess;
    ULONG objectTypeIndex;
    ULONG handleAttributes;
    ULONG reserved;
};

struct NativeProcessHandleSnapshotInformation {
    ULONG_PTR numberOfHandles;
    ULONG_PTR reserved;
    NativeProcessHandleTableEntryInformation handles[1];
};

static_assert(sizeof(NativeProcessHandleTableEntryInformation) == 40U);
static_assert(offsetof(NativeProcessHandleSnapshotInformation, handles) == 16U);

std::atomic<NtQueryInformationThreadFn> g_queryInformationThread{nullptr};
std::atomic<void*> g_resumeThreadTarget{nullptr};
SRWLOCK g_resumeHookStateLock = SRWLOCK_INIT;
unsigned int g_pendingTargetResumes = 0U;
thread_local bool g_appCertTargetResumePending = false;

template <typename Function>
LPVOID FunctionAddress(const Function function) noexcept {
    static_assert(sizeof(Function) == sizeof(LPVOID));
    LPVOID address = nullptr;
    std::memcpy(&address, &function, sizeof(address));
    return address;
}

void DebugMessage(const wchar_t* message) noexcept {
    OutputDebugStringW(L"[RivalsSkinLoader] ");
    OutputDebugStringW(message);
    OutputDebugStringW(L"\n");
}

void DebugPatchResult(const PatchResult& result) noexcept {
    std::array<wchar_t, 512> buffer{};
    if (result.patched && result.error == PatchError::none) {
        (void)_snwprintf_s(
            buffer.data(), buffer.size(), _TRUNCATE,
            L"patched child: call=%p getter=%p keys=%p marker=%p; restoration monitor armed",
            reinterpret_cast<void*>(result.callSite),
            reinterpret_cast<void*>(result.getter),
            reinterpret_cast<void*>(result.signingStorage),
            reinterpret_cast<void*>(result.restoration.completionMarker));
    } else {
        (void)_snwprintf_s(
            buffer.data(), buffer.size(), _TRUNCATE,
            L"child patch %ls: %ls (Win32 error %lu)",
            result.patched ? L"completed with warning" : L"failed",
            PatchErrorText(result.error),
            result.systemError);
    }
    DebugMessage(buffer.data());
}

bool CurrentProcessImage(
    std::array<wchar_t, 32768>& path,
    std::wstring_view& image) noexcept {
    const DWORD length = GetModuleFileNameW(
        nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0U || length >= path.size()) {
        return false;
    }
    image = std::wstring_view(path.data(), length);
    return true;
}

bool QueryThreadProcessId(
    const HANDLE threadHandle,
    ULONG_PTR& processId) noexcept {
    const auto queryInformationThread =
        g_queryInformationThread.load(std::memory_order_acquire);
    if (queryInformationThread == nullptr || threadHandle == nullptr) {
        return false;
    }

    NativeThreadBasicInformation information{};
    ULONG returned = 0U;
    const NTSTATUS status = queryInformationThread(
        threadHandle,
        static_cast<THREADINFOCLASS>(0),  // ThreadBasicInformation
        &information,
        static_cast<ULONG>(sizeof(information)),
        &returned);
    if (!NtSuccess(status) || information.clientId.UniqueProcess == nullptr) {
        return false;
    }
    processId = reinterpret_cast<ULONG_PTR>(
        information.clientId.UniqueProcess);
    return true;
}

bool ProcessMatchesTargetLaunch(const HANDLE processHandle) noexcept {
    const auto& api = NativeApi::Get();
    if (api.queryInformationProcess == nullptr) {
        return false;
    }

    // ProcessImageFileName returns a UNICODE_STRING followed by its NT path in
    // the caller's buffer. Validate the embedded pointer before using it.
    alignas(UNICODE_STRING) std::array<std::byte, 65536U> imageBuffer{};
    ULONG returned = 0U;
    const NTSTATUS status = api.queryInformationProcess(
        processHandle,
        ProcessImageFileName,
        imageBuffer.data(),
        static_cast<ULONG>(imageBuffer.size()),
        &returned);
    if (!NtSuccess(status) || returned < sizeof(UNICODE_STRING)) {
        return false;
    }

    const auto* const imageName =
        reinterpret_cast<const UNICODE_STRING*>(imageBuffer.data());
    if (imageName->Buffer == nullptr || imageName->Length == 0U ||
        (imageName->Length % sizeof(wchar_t)) != 0U) {
        return false;
    }
    const auto bufferStart =
        reinterpret_cast<std::uintptr_t>(imageBuffer.data());
    const auto nameStart = reinterpret_cast<std::uintptr_t>(imageName->Buffer);
    if (nameStart < bufferStart || imageName->Length > imageBuffer.size() ||
        nameStart - bufferStart > imageBuffer.size() - imageName->Length) {
        return false;
    }

    std::array<wchar_t, 32768> parentPath{};
    std::wstring_view parentImage;
    if (!CurrentProcessImage(parentPath, parentImage)) {
        return false;
    }
    const std::wstring_view childImage(
        imageName->Buffer,
        imageName->Length / sizeof(wchar_t));
    return IsTargetLaunch(parentImage, childImage);
}

HANDLE FindExistingPatchProcessHandle(const ULONG_PTR processId) noexcept {
    const auto& api = NativeApi::Get();
    if (api.queryInformationProcess == nullptr || processId == 0U) {
        return nullptr;
    }

    // On the first AppCert-triggering CreateProcess call, KernelBase has
    // already received the child process handle from NtCreateUserProcess but
    // has not yet copied it to the caller's PROCESS_INFORMATION. Query only
    // this parent process's handle table and borrow that existing handle.
    try {
        std::vector<std::byte> buffer(kInitialHandleSnapshotBytes);
        for (unsigned int attempt = 0U;
             attempt < kMaximumHandleSnapshotAttempts;
             ++attempt) {
            ULONG returned = 0U;
            const NTSTATUS status = api.queryInformationProcess(
                GetCurrentProcess(),
                kProcessHandleInformation,
                buffer.data(),
                static_cast<ULONG>(buffer.size()),
                &returned);
            if (NtSuccess(status)) {
                constexpr std::size_t headerBytes = offsetof(
                    NativeProcessHandleSnapshotInformation, handles);
                const std::size_t usedBytes = returned == 0U
                                                  ? buffer.size()
                                                  : returned;
                if (usedBytes < headerBytes || usedBytes > buffer.size()) {
                    return nullptr;
                }

                const auto* const snapshot = reinterpret_cast<
                    const NativeProcessHandleSnapshotInformation*>(
                    buffer.data());
                const std::size_t availableEntries =
                    (usedBytes - headerBytes) /
                    sizeof(NativeProcessHandleTableEntryInformation);
                if (snapshot->numberOfHandles > availableEntries) {
                    return nullptr;
                }

                for (ULONG_PTR index = 0U;
                     index < snapshot->numberOfHandles;
                     ++index) {
                    const auto& entry = snapshot->handles[index];
                    if (entry.handleValue == nullptr ||
                        entry.handleValue == INVALID_HANDLE_VALUE ||
                        (entry.grantedAccess & kPatchProcessAccess) !=
                            kPatchProcessAccess) {
                        continue;
                    }

                    NativeProcessBasicInformation information{};
                    ULONG processInformationBytes = 0U;
                    const NTSTATUS processStatus = api.queryInformationProcess(
                        entry.handleValue,
                        ProcessBasicInformation,
                        &information,
                        static_cast<ULONG>(sizeof(information)),
                        &processInformationBytes);
                    if (!NtSuccess(processStatus) ||
                        information.processId != processId) {
                        continue;
                    }

                    // The PID and image are revalidated after the snapshot so
                    // a stale or concurrently reused handle cannot select an
                    // unrelated process. Ownership remains with KernelBase;
                    // this code must neither duplicate nor close the handle.
                    if (ProcessMatchesTargetLaunch(entry.handleValue)) {
                        return entry.handleValue;
                    }
                }
                return nullptr;
            }

            if (status != kStatusInfoLengthMismatch) {
                return nullptr;
            }
            const std::size_t doubled = buffer.size() * 2U;
            const std::size_t requested = returned > buffer.size()
                                              ? returned
                                              : doubled;
            const std::size_t nextSize = requested > doubled
                                             ? requested
                                             : doubled;
            if (nextSize > kMaximumHandleSnapshotBytes) {
                return nullptr;
            }
            buffer.resize(nextSize);
        }
    } catch (...) {
        // Allocation failure must not break the caller's CreateProcess path.
    }
    return nullptr;
}

void CompleteTargetResume() noexcept {
    AcquireSRWLockExclusive(&g_resumeHookStateLock);
    if (g_pendingTargetResumes != 0U) {
        --g_pendingTargetResumes;
    }
    if (g_pendingTargetResumes == 0U) {
        void* const target =
            g_resumeThreadTarget.load(std::memory_order_acquire);
        if (target != nullptr) {
            krunk::Unhook(target);
        }
    }
    ReleaseSRWLockExclusive(&g_resumeHookStateLock);
}

NTSTATUS NTAPI HookedNtResumeThread(
    const HANDLE threadHandle,
    const PULONG previousSuspendCount) {
    void* const hookFunction = FunctionAddress(&HookedNtResumeThread);
    void* const trampoline = krunk::TrampolineByHook(hookFunction);
    NtResumeThreadFn originalNtResumeThread = nullptr;
    static_assert(sizeof(originalNtResumeThread) == sizeof(trampoline));
    std::memcpy(
        &originalNtResumeThread,
        &trampoline,
        sizeof(originalNtResumeThread));
    if (originalNtResumeThread == nullptr) {
        return static_cast<NTSTATUS>(0xC000007AL);  // STATUS_PROCEDURE_NOT_FOUND
    }

    const bool appCertTargetPending = g_appCertTargetResumePending;
    g_appCertTargetResumePending = false;

    ULONG_PTR processId = 0U;
    if (appCertTargetPending &&
        QueryThreadProcessId(threadHandle, processId)) {
        const HANDLE processHandle =
            FindExistingPatchProcessHandle(processId);
        if (processHandle != nullptr) {
            DebugPatchResult(PatchSuspendedProcess(processHandle));
        } else {
            DebugMessage(
                L"no suitable existing child process handle was found; "
                L"resuming without a patch");
        }
    }

    // Patch (or fail open) while the primary thread is still suspended, then
    // preserve the caller's exact resume operation and suspend-count result.
    const NTSTATUS status =
        originalNtResumeThread(threadHandle, previousSuspendCount);
    if (appCertTargetPending) {
        CompleteTargetResume();
    }
    return status;
}

template <typename Function>
bool ResolveExport(
    const HMODULE module,
    const char* name,
    Function& destination) noexcept {
    static_assert(sizeof(Function) == sizeof(FARPROC));
    const FARPROC exported = GetProcAddress(module, name);
    std::memcpy(&destination, &exported, sizeof(destination));
    return destination != nullptr;
}

DWORD ArmTargetResumeHook() noexcept {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        DebugMessage(L"ntdll.dll is not loaded");
        return ERROR_MOD_NOT_FOUND;
    }
    NtQueryInformationThreadFn queryInformationThread = nullptr;
    if (!ResolveExport(
            ntdll,
            "NtQueryInformationThread",
            queryInformationThread)) {
        DebugMessage(L"required native pre-resume APIs are unavailable");
        return ERROR_PROC_NOT_FOUND;
    }
    g_queryInformationThread.store(
        queryInformationThread,
        std::memory_order_release);
    const FARPROC exported = GetProcAddress(ntdll, "NtResumeThread");
    if (exported == nullptr) {
        DebugMessage(L"NtResumeThread is unavailable");
        return ERROR_PROC_NOT_FOUND;
    }
    void* target = nullptr;
    static_assert(sizeof(target) == sizeof(exported));
    std::memcpy(&target, &exported, sizeof(target));
    g_resumeThreadTarget.store(target, std::memory_order_release);

    const krunk::HookStatus hookStatus = krunk::Hook(
        target, FunctionAddress(&HookedNtResumeThread));
    if (hookStatus != krunk::HookStatus::success &&
        hookStatus != krunk::HookStatus::hook_already_exists) {
        std::array<wchar_t, 160> buffer{};
        (void)_snwprintf_s(
            buffer.data(), buffer.size(), _TRUNCATE,
            L"KrunkHook failed for NtResumeThread with status %u",
            static_cast<unsigned int>(hookStatus));
        DebugMessage(buffer.data());
        return ERROR_DLL_INIT_FAILED;
    }
    DebugMessage(L"KrunkHook armed NtResumeThread for one target launch");
    return ERROR_SUCCESS;
}

}  // namespace

bool ShouldInstallInCurrentProcess() noexcept {
    std::array<wchar_t, 32768> path{};
    std::wstring_view image;
    return CurrentProcessImage(path, image) && IsTargetParentImage(image);
}

void PrepareAppCertProcessCreation(
    const wchar_t* applicationName,
    const DWORD reason) noexcept {
    if (reason != kAppCertProcessCreationQuery ||
        !ShouldInstallInCurrentProcess()) {
        return;
    }

    std::array<wchar_t, 32768> parentPath{};
    std::wstring_view parentImage;
    const bool target = CurrentProcessImage(parentPath, parentImage) &&
                        IsTargetLaunch(
                            parentImage,
                            applicationName,
                            nullptr);
    if (!target) {
        return;
    }

    // AppCert runs after NtCreateUserProcess and immediately before the normal
    // CreateProcessInternalW resume. Arm one same-thread resume token and keep
    // the global hook active until every concurrently armed callback completes.
    AcquireSRWLockExclusive(&g_resumeHookStateLock);
    if (!g_appCertTargetResumePending) {
        ++g_pendingTargetResumes;
        g_appCertTargetResumePending = true;
    }
    const DWORD hookResult = ArmTargetResumeHook();
    if (hookResult != ERROR_SUCCESS && g_appCertTargetResumePending) {
        g_appCertTargetResumePending = false;
        if (g_pendingTargetResumes != 0U) {
            --g_pendingTargetResumes;
        }
    }
    ReleaseSRWLockExclusive(&g_resumeHookStateLock);
}

}  // namespace rsl
