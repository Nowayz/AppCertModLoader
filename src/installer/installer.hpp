#pragma once

#include <string>

namespace rsl::installer {

struct OperationResult {
    bool succeeded = false;
    bool rebootRequired = false;
    std::wstring detail;
};

[[nodiscard]] OperationResult Install(const std::wstring& sourceDll) noexcept;
[[nodiscard]] OperationResult Uninstall() noexcept;
[[nodiscard]] OperationResult Status() noexcept;
[[nodiscard]] std::wstring DefaultSiblingDllPath() noexcept;

}  // namespace rsl::installer

