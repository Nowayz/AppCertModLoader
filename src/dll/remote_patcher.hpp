#pragma once

#include "common/patch_builder.hpp"

#include <Windows.h>

#include <array>
#include <cstdint>

namespace rsl {

enum class PatchError {
    none,
    native_api_unavailable,
    process_query_failed,
    image_base_read_failed,
    invalid_pe_image,
    text_section_missing,
    memory_query_failed,
    memory_read_failed,
    signature_not_found,
    signature_ambiguous,
    invalid_call_target,
    signing_storage_not_found,
    signing_storage_invalid,
    startup_name_not_found,
    startup_name_ambiguous,
    startup_reference_not_found,
    startup_reference_ambiguous,
    startup_function_not_found,
    startup_marker_not_found,
    startup_marker_ambiguous,
    startup_marker_invalid,
    patch_build_failed,
    protection_change_failed,
    memory_write_failed,
    patch_verify_failed,
    protection_restore_failed,
    instruction_cache_flush_failed,
    restoration_monitor_start_failed,
    unexpected_exception,
};

struct PatchRestorationState {
    ULONG_PTR processId = 0U;
    std::uintptr_t imageBase = 0U;
    std::uint32_t imageSize = 0U;
    std::uintptr_t completionMarker = 0U;
    std::uintptr_t patchAddress = 0U;
    ULONG originalProtection = 0U;
    std::array<std::uint8_t, kSigningGetterPatchSize> originalBytes{};
    std::array<std::uint8_t, kSigningGetterPatchSize> patchedBytes{};
};

struct PatchResult {
    bool patched = false;
    PatchError error = PatchError::none;
    DWORD systemError = ERROR_SUCCESS;
    std::uintptr_t callSite = 0;
    std::uintptr_t getter = 0;
    std::uintptr_t signingStorage = 0;
    bool restorationMonitorStarted = false;
    PatchRestorationState restoration{};
};

[[nodiscard]] PatchResult PatchSuspendedProcess(HANDLE process) noexcept;
[[nodiscard]] const wchar_t* PatchErrorText(PatchError error) noexcept;

}  // namespace rsl
