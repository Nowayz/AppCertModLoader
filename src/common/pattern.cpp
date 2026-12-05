#include "common/pattern.hpp"

#include <algorithm>

namespace rsl {

bool PatternMatchesAt(
    const std::span<const std::uint8_t> haystack,
    const std::size_t offset,
    const PatternView pattern) noexcept {
    if (pattern.bytes.size() != pattern.mask.size() ||
        pattern.bytes.empty() || offset > haystack.size() ||
        pattern.bytes.size() > haystack.size() - offset) {
        return false;
    }

    for (std::size_t index = 0; index < pattern.bytes.size(); ++index) {
        if (pattern.mask[index] != 0U &&
            haystack[offset + index] != pattern.bytes[index]) {
            return false;
        }
    }
    return true;
}

std::vector<std::size_t> FindPatternMatches(
    const std::span<const std::uint8_t> haystack,
    const PatternView pattern,
    const std::size_t maximumMatches) {
    std::vector<std::size_t> matches;
    if (pattern.bytes.size() != pattern.mask.size() || pattern.bytes.empty() ||
        haystack.size() < pattern.bytes.size() || maximumMatches == 0U) {
        return matches;
    }

    const auto last = haystack.size() - pattern.bytes.size();
    for (std::size_t offset = 0; offset <= last; ++offset) {
        if (PatternMatchesAt(haystack, offset, pattern)) {
            matches.push_back(offset);
            if (matches.size() >= maximumMatches) {
                break;
            }
        }
    }
    return matches;
}

}  // namespace rsl

