#pragma once

#include <string_view>

namespace rsl {

[[nodiscard]] std::wstring_view BaseName(std::wstring_view path) noexcept;
[[nodiscard]] std::wstring_view CommandLineImage(std::wstring_view commandLine) noexcept;
[[nodiscard]] bool EqualsOrdinalIgnoreCase(
    std::wstring_view left,
    std::wstring_view right) noexcept;
[[nodiscard]] bool IsTargetApplication(
    const wchar_t* applicationName,
    const wchar_t* commandLine) noexcept;
[[nodiscard]] bool IsTargetParentImage(std::wstring_view imagePath) noexcept;
[[nodiscard]] bool IsTargetLaunch(
    std::wstring_view parentImagePath,
    const wchar_t* applicationName,
    const wchar_t* commandLine) noexcept;
[[nodiscard]] bool IsTargetLaunch(
    std::wstring_view parentImagePath,
    std::wstring_view childImagePath) noexcept;

}  // namespace rsl
