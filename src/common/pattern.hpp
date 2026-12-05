#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace rsl {

struct PatternView {
    std::span<const std::uint8_t> bytes;
    std::span<const std::uint8_t> mask;
};

[[nodiscard]] std::vector<std::size_t> FindPatternMatches(
    std::span<const std::uint8_t> haystack,
    PatternView pattern,
    std::size_t maximumMatches = static_cast<std::size_t>(-1));

[[nodiscard]] bool PatternMatchesAt(
    std::span<const std::uint8_t> haystack,
    std::size_t offset,
    PatternView pattern) noexcept;

}  // namespace rsl

