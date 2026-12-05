#pragma once

// In-tree modernization of Nowayz/KrunkHook's one-byte HLT/VEH design
// (commit 27997c0e6a38d74a8b28a409b7faa87dafb340c7).

#include <cstddef>
#include <cstdint>

namespace krunk {

enum class HookStatus {
    success = 0,
    invalid_argument,
    handler_install_failed,
    target_not_executable,
    unsupported_first_instruction,
    trampoline_allocation_failed,
    hook_capacity_exhausted,
    hook_already_exists,
    patch_protection_failed,
};

// Installs KrunkHook's one-byte HLT/VEH hook. The record and trampoline are
// published before the target byte is patched, so the detour can immediately
// call TrampolineByHook even if another thread reaches the target concurrently.
[[nodiscard]] HookStatus Hook(void* function, void* hookFunction) noexcept;

[[nodiscard]] void* TrampolineByHook(void* hookFunction) noexcept;
[[nodiscard]] void* TrampolineByFunction(void* function) noexcept;

// Unhook disables VEH redirection, restores the original byte, waits 100
// nanoseconds, and then releases the trampoline.
void Unhook(void* function) noexcept;
void ClearHooks() noexcept;

namespace detail {

// Returns zero for a first instruction that cannot be copied safely into a
// trampoline. Exposed only so supported Windows-prologue forms can be tested.
[[nodiscard]] std::size_t DecodeFirstInstructionLength(
    const std::uint8_t* code,
    std::size_t available) noexcept;

}  // namespace detail
}  // namespace krunk
