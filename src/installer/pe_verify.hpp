#pragma once

#include <string>

namespace rsl::installer {

struct PeVerification {
    bool valid = false;
    std::wstring detail;
};

[[nodiscard]] PeVerification VerifyAppCertDll(const std::wstring& path) noexcept;

}  // namespace rsl::installer

