#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace rsl {

inline constexpr char kPostStartupScreenFunctionName[] =
    "FEngineLoop::PreInitPostStartupScreen";

struct StartupMarkerStore {
    std::size_t instructionOffset = 0U;
    std::uintptr_t destination = 0U;
};

// Finds x64 RIP-relative LEA instructions whose effective address is target.
// The register chosen by the compiler is deliberately ignored.
[[nodiscard]] std::vector<std::size_t> FindRipRelativeLeaReferences(
    std::span<const std::uint8_t> code,
    std::uintptr_t codeAddress,
    std::uintptr_t target,
    std::size_t maximumMatches = static_cast<std::size_t>(-1));

// Finds the timestamp store used at the end of the named Unreal startup
// routine. The compiler emits a multiply and add of one XMM register followed
// by a RIP-relative MOVSD store of that register. Only stores near the end of
// the supplied runtime-function body are accepted.
[[nodiscard]] std::vector<StartupMarkerStore> FindStartupMarkerStores(
    std::span<const std::uint8_t> functionCode,
    std::uintptr_t functionAddress,
    std::size_t maximumMatches = static_cast<std::size_t>(-1));

}  // namespace rsl
