#include "common/patch_builder.hpp"
#include "common/pattern.hpp"
#include "common/startup_marker.hpp"
#include "common/target_filter.hpp"
#include "krunkhook/krunk.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

int failures = 0;

void Check(const bool condition, const std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

template <typename Function>
void* FunctionAddress(const Function function) noexcept {
    static_assert(sizeof(Function) == sizeof(void*));
    void* address = nullptr;
    std::memcpy(&address, &function, sizeof(address));
    return address;
}

using IntegerFunction = int (*)(int);

__declspec(noinline) int HookTarget(const int value) {
    return value + 1;
}

__declspec(noinline) int HookDetour(const int value) {
    void* const trampoline = krunk::TrampolineByHook(FunctionAddress(&HookDetour));
    IntegerFunction original = nullptr;
    static_assert(sizeof(original) == sizeof(trampoline));
    std::memcpy(&original, &trampoline, sizeof(original));
    return original == nullptr ? -1000 : original(value) + 10;
}

std::int32_t ReadI32(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) {
    std::int32_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

void WriteI32(
    const std::span<std::uint8_t> bytes,
    const std::size_t offset,
    const std::int32_t value) {
    std::memcpy(bytes.data() + offset, &value, sizeof(value));
}

void TargetFilteringTests() {
    Check(
        rsl::IsTargetApplication(
            L"C:\\Games\\Marvel-Win64-Shipping.exe", nullptr),
        "absolute application path matches");
    Check(
        rsl::IsTargetApplication(
            nullptr,
            L"  \"C:\\Program Files\\MarvelRivals\\Marvel-Win64-Shipping.exe\" -launcher=Steam"),
        "quoted command line matches");
    Check(
        rsl::IsTargetApplication(
            L"c:/games/MARVEL-WIN64-SHIPPING.EXE", L"ignored.exe"),
        "matching is ordinal case-insensitive");
    Check(
        !rsl::IsTargetApplication(
            L"Marvel-Win64-Shipping.exe.bak", nullptr),
        "suffix does not match");
    Check(
        !rsl::IsTargetApplication(
            nullptr, L"C:\\Program Files\\MarvelRivals\\Marvel-Win64-Shipping.exe -arg"),
        "unquoted path with spaces is not guessed");
    Check(
        rsl::IsTargetParentImage(L"C:\\Games\\MarvelRivals\\MarvelGame\\Marvel.exe"),
        "Marvel bootstrap is the target parent");
    Check(
        !rsl::IsTargetParentImage(L"C:\\Program Files (x86)\\Steam\\steam.exe"),
        "Steam is not the immediate target parent");
    Check(
        !rsl::IsTargetParentImage(L"C:\\Games\\MarvelRivals\\MarvelRivals_Launcher.exe"),
        "launcher UI is not the immediate target parent");
    Check(
        rsl::IsTargetLaunch(
            L"C:\\Games\\MarvelRivals\\MarvelGame\\Marvel.exe",
            L"C:\\Games\\MarvelRivals\\MarvelGame\\Marvel\\Binaries\\Win64\\Marvel-Win64-Shipping.exe",
            nullptr),
        "exact Marvel parent and Shipping child pair matches");
    Check(
        !rsl::IsTargetLaunch(
            L"C:\\Program Files (x86)\\Steam\\steam.exe",
            L"Marvel-Win64-Shipping.exe", nullptr),
        "target child from Steam is rejected");
    Check(
        !rsl::IsTargetLaunch(
            L"C:\\Games\\MarvelRivals\\MarvelGame\\Marvel.exe",
            L"RslNoopChild.exe", nullptr),
        "non-target child from Marvel is rejected");
}

void PatternTests() {
    const std::array<std::uint8_t, 4> patternBytes = {0xAA, 0, 0xCC, 0xDD};
    const std::array<std::uint8_t, 4> mask = {1, 0, 1, 1};
    const std::array<std::uint8_t, 10> data = {
        0, 0xAA, 0x42, 0xCC, 0xDD, 0xAA, 0x99, 0xCC, 0xDD, 0,
    };
    const auto matches = rsl::FindPatternMatches(
        data, rsl::PatternView{patternBytes, mask});
    Check(matches == std::vector<std::size_t>({1U, 5U}), "wildcard scan finds all matches");
    Check(
        rsl::FindPatternMatches(
            data, rsl::PatternView{patternBytes, mask}, 1U) ==
            std::vector<std::size_t>({1U}),
        "scan respects maximum match count");
}

void StartupMarkerTests() {
    constexpr std::uintptr_t codeAddress = 0x140100000ULL;
    constexpr std::uintptr_t nameAddress = 0x14A200000ULL;
    std::array<std::uint8_t, 64> references{};
    references.fill(0x90U);
    constexpr std::size_t referenceOffset = 11U;
    references[referenceOffset] = 0x4CU;
    references[referenceOffset + 1U] = 0x8DU;
    references[referenceOffset + 2U] = 0x05U;
    WriteI32(
        references,
        referenceOffset + 3U,
        static_cast<std::int32_t>(
            nameAddress - (codeAddress + referenceOffset + 7U)));
    Check(
        rsl::FindRipRelativeLeaReferences(
            references, codeAddress, nameAddress) ==
            std::vector<std::size_t>({referenceOffset}),
        "startup name RIP-relative LEA is resolved without fixing its register");

    constexpr std::uintptr_t functionAddress = 0x140200000ULL;
    constexpr std::uintptr_t scaleAddress = 0x14A210000ULL;
    constexpr std::uintptr_t biasAddress = 0x14A210008ULL;
    constexpr std::uintptr_t markerAddress = 0x14F000000ULL;
    std::array<std::uint8_t, 256> function{};
    function.fill(0x90U);
    const auto putScalarRipInstruction = [&](
        const std::size_t offset,
        const std::uint8_t opcode,
        const std::uintptr_t destination) {
        function[offset] = 0xF2U;
        function[offset + 1U] = 0x0FU;
        function[offset + 2U] = opcode;
        function[offset + 3U] = 0x1DU;  // XMM3, RIP-relative memory.
        WriteI32(
            function,
            offset + 4U,
            static_cast<std::int32_t>(
                destination - (functionAddress + offset + 8U)));
    };
    putScalarRipInstruction(180U, 0x59U, scaleAddress);
    putScalarRipInstruction(188U, 0x58U, biasAddress);
    putScalarRipInstruction(196U, 0x11U, markerAddress);

    const auto stores = rsl::FindStartupMarkerStores(
        function, functionAddress);
    Check(
        stores.size() == 1U &&
            stores.front().instructionOffset == 196U &&
            stores.front().destination == markerAddress,
        "startup timing multiply/add/store resolves the writable marker");

    function[191U] = 0x15U;  // Change ADDSD to XMM2.
    Check(
        rsl::FindStartupMarkerStores(function, functionAddress).empty(),
        "mismatched timing registers are rejected");

    constexpr std::uintptr_t currentEpilogueAddress = 0x14433FFC4ULL;
    constexpr std::array<std::uint8_t, 88> currentEpilogue = {
        0x48, 0x8D, 0x4D, 0x48, 0xE8, 0x03, 0xC2, 0xA9, 0xFC, 0x48, 0x8D, 0x4C,
        0x24, 0x50, 0xFF, 0x15, 0x08, 0x45, 0xDF, 0x05, 0x0F, 0x57, 0xC0, 0x8B,
        0xC6, 0xF2, 0x48, 0x0F, 0x2A, 0x44, 0x24, 0x50, 0xF2, 0x0F, 0x59, 0x05,
        0x24, 0x25, 0x1C, 0x0B, 0xF2, 0x0F, 0x58, 0x05, 0x94, 0x41, 0xE5, 0x05,
        0xF2, 0x0F, 0x11, 0x05, 0xFC, 0x61, 0x1F, 0x0B, 0x48, 0x8B, 0x8D, 0x40,
        0x01, 0x00, 0x00, 0x48, 0x33, 0xCC, 0xE8, 0x85, 0x16, 0xBE, 0x05, 0x48,
        0x81, 0xC4, 0xA0, 0x02, 0x00, 0x00, 0x41, 0x5C, 0x5E, 0x5D, 0xC3, 0xCC,
        0xCC, 0xCC, 0xCC, 0xCC,
    };
    const auto currentStores = rsl::FindStartupMarkerStores(
        currentEpilogue, currentEpilogueAddress);
    Check(
        currentStores.size() == 1U &&
            currentStores.front().destination == 0x14F5361F8ULL,
        "current game epilogue resolves GEnginePreInitPostStartupScreenEndTime");
}

void PatchBuilderTests() {
    constexpr std::uintptr_t callAddress = 0x1000U;
    constexpr std::uintptr_t callTarget = 0x2345U;
    std::array<std::uint8_t, 5> call = {0xE8, 0, 0, 0, 0};
    WriteI32(
        call, 1U,
        static_cast<std::int32_t>(callTarget - (callAddress + call.size())));
    Check(
        rsl::ResolveRelativeCallTarget(call, callAddress) == callTarget,
        "relative CALL target resolves");

    constexpr std::uintptr_t getterAddress = 0x10000000U;
    constexpr std::uintptr_t storageAddress = 0x1000A000U;
    std::array<std::uint8_t, 128> getter{};
    const auto putReturnPattern = [&](const std::size_t offset) {
        const std::array<std::uint8_t, 12> bytes = {
            0x48, 0x8D, 0x05, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        };
        std::copy(bytes.begin(), bytes.end(), getter.begin() + offset);
        const auto instructionEnd = getterAddress + offset + 7U;
        WriteI32(
            getter, offset + 3U,
            static_cast<std::int32_t>(storageAddress - instructionEnd));
    };
    putReturnPattern(24U);
    putReturnPattern(80U);
    Check(
        rsl::FindSigningKeyStorage(getter, getterAddress) == storageAddress,
        "both getter return paths resolve the same storage");

    const auto patch = rsl::BuildSigningGetterPatch(getterAddress, storageAddress);
    Check(patch.has_value(), "getter patch is encodable");
    if (patch.has_value()) {
        Check((*patch)[0] == 0x31 && (*patch)[1] == 0xC0, "patch starts with xor eax,eax");
        const auto firstTarget = static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(getterAddress + 9U) + ReadI32(*patch, 5U));
        const auto secondTarget = static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(getterAddress + 16U) + ReadI32(*patch, 12U));
        const auto leaTarget = static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(getterAddress + 23U) + ReadI32(*patch, 19U));
        Check(firstTarget == storageAddress, "first zero store targets delegate function");
        Check(secondTarget == storageAddress + 8U, "second zero store targets size and padding");
        Check(leaTarget == storageAddress, "return value points to engine storage");
        Check(patch->back() == 0xC3, "patch returns directly");
    }

    constexpr std::uintptr_t currentGetter = 0x140F01CA0ULL;
    constexpr std::uintptr_t currentStorage = 0x14F534B50ULL;
    const std::array<std::uint8_t, rsl::kSigningGetterPatchSize> expectedCurrentPatch = {
        0x31, 0xC0,
        0x48, 0x89, 0x05, 0xA7, 0x2E, 0x63, 0x0E,
        0x48, 0x89, 0x05, 0xA8, 0x2E, 0x63, 0x0E,
        0x48, 0x8D, 0x05, 0x99, 0x2E, 0x63, 0x0E,
        0xC3,
    };
    Check(
        rsl::BuildSigningGetterPatch(currentGetter, currentStorage) == expectedCurrentPatch,
        "current-build patch bytes match independently calculated displacements");

    WriteI32(
        getter, 83U,
        static_cast<std::int32_t>((storageAddress + 0x100U) - (getterAddress + 87U)));
    Check(
        !rsl::FindSigningKeyStorage(getter, getterAddress).has_value(),
        "conflicting return paths are rejected");
}

void KrunkDecoderTests() {
    const std::array<std::uint8_t, 2> currentWindowsPrologue = {0x40, 0x53};
    Check(
        krunk::detail::DecodeFirstInstructionLength(
            currentWindowsPrologue.data(), currentWindowsPrologue.size()) == 2U,
        "Krunk decoder accepts current REX push prologue");

    const std::array<std::uint8_t, 5> stackSave = {0x48, 0x89, 0x5C, 0x24, 0x08};
    Check(
        krunk::detail::DecodeFirstInstructionLength(stackSave.data(), stackSave.size()) == 5U,
        "Krunk decoder accepts stack-relative register save");

    const std::array<std::uint8_t, 3> registerMove = {0x4C, 0x8B, 0xDC};
    Check(
        krunk::detail::DecodeFirstInstructionLength(
            registerMove.data(), registerMove.size()) == 3U,
        "Krunk decoder accepts register-only move");

    const std::array<std::uint8_t, 4> endBranch = {0xF3, 0x0F, 0x1E, 0xFA};
    Check(
        krunk::detail::DecodeFirstInstructionLength(endBranch.data(), endBranch.size()) == 4U,
        "Krunk decoder accepts ENDBR64");

    const std::array<std::uint8_t, 7> ripRelative = {
        0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44,
    };
    Check(
        krunk::detail::DecodeFirstInstructionLength(ripRelative.data(), ripRelative.size()) == 0U,
        "Krunk decoder rejects RIP-relative instructions");

    const std::array<std::uint8_t, 5> relativeJump = {0xE9, 0, 0, 0, 0};
    Check(
        krunk::detail::DecodeFirstInstructionLength(relativeJump.data(), relativeJump.size()) == 0U,
        "Krunk decoder rejects relative branches");
}

void KrunkHookLifecycleTest() {
    IntegerFunction target = &HookTarget;
    Check(target(1) == 2, "Krunk test target starts unhooked");
    const krunk::HookStatus status = krunk::Hook(
        FunctionAddress(&HookTarget), FunctionAddress(&HookDetour));
    Check(status == krunk::HookStatus::success, "Krunk installs one-byte hook");
    if (status == krunk::HookStatus::success) {
        Check(target(1) == 12, "Krunk detour calls the original trampoline");
        krunk::Unhook(FunctionAddress(&HookTarget));
        Check(target(1) == 2, "Krunk unhook restores the original instruction");
        const krunk::HookStatus rearmStatus = krunk::Hook(
            FunctionAddress(&HookTarget), FunctionAddress(&HookDetour));
        Check(
            rearmStatus == krunk::HookStatus::success,
            "Krunk rearms a retired hook record");
        if (rearmStatus == krunk::HookStatus::success) {
            Check(target(1) == 12, "rearmed Krunk hook calls its trampoline");
            krunk::Unhook(FunctionAddress(&HookTarget));
            Check(target(1) == 2, "rearmed Krunk hook retires cleanly");
        }
    }
}

}  // namespace

int main() {
    TargetFilteringTests();
    PatternTests();
    StartupMarkerTests();
    PatchBuilderTests();
    KrunkDecoderTests();
    KrunkHookLifecycleTest();
    if (failures == 0) {
        std::cout << "All core tests passed.\n";
    }
    return failures == 0 ? 0 : 1;
}
