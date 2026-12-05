#pragma once

#include <Windows.h>

namespace rsl {

[[nodiscard]] bool ShouldInstallInCurrentProcess() noexcept;
void PrepareAppCertProcessCreation(
    const wchar_t* applicationName,
    DWORD reason) noexcept;

}  // namespace rsl
