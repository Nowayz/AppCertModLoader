#include "common/startup_marker.hpp"

#include <cstring>
#include <limits>
#include <optional>

namespace rsl {
namespace {

constexpr std::size_t kRipLeaSize = 7U;
constexpr std::size_t kMaximumTimingSequenceBytes = 96U;
constexpr std::size_t kMaximumStoreDistanceFromFunctionEnd = 1024U;

std::optional<std::uintptr_t> AddSigned(
    const std::uintptr_t base,
    const std::int32_t displacement) noexcept {
    if (displacement >= 0) {
        const auto positive = static_cast<std::uintptr_t>(displacement);
        if (positive > std::numeric_limits<std::uintptr_t>::max() - base) {
            return std::nullopt;
        }
        return base + positive;
    }

    const auto magnitude = static_cast<std::uintptr_t>(
        -static_cast<std::int64_t>(displacement));
    if (magnitude > base) {
        return std::nullopt;
    }
    return base - magnitude;
}

struct RipScalarInstruction {
    std::size_t size = 0U;
    std::uint8_t xmmRegister = 0U;
    std::uintptr_t destination = 0U;
};

std::optional<RipScalarInstruction> DecodeRipScalarInstruction(
    const std::span<const std::uint8_t> code,
    const std::size_t offset,
    const std::uintptr_t codeAddress,
    const std::uint8_t opcode) noexcept {
    if (offset >= code.size() || code[offset] != 0xF2U) {
        return std::nullopt;
    }

    std::size_t cursor = offset + 1U;
    std::uint8_t rex = 0U;
    if (cursor < code.size() &&
        code[cursor] >= 0x40U && code[cursor] <= 0x4FU) {
        rex = code[cursor++];
    }
    if (cursor > code.size() || code.size() - cursor < 7U ||
        code[cursor] != 0x0FU || code[cursor + 1U] != opcode) {
        return std::nullopt;
    }

    const std::uint8_t modrm = code[cursor + 2U];
    if ((modrm & 0xC7U) != 0x05U) {
        return std::nullopt;
    }

    std::int32_t displacement = 0;
    std::memcpy(
        &displacement,
        code.data() + cursor + 3U,
        sizeof(displacement));
    const std::size_t instructionSize = cursor + 7U - offset;
    if (codeAddress > std::numeric_limits<std::uintptr_t>::max() - offset ||
        codeAddress + offset >
            std::numeric_limits<std::uintptr_t>::max() - instructionSize) {
        return std::nullopt;
    }
    const auto destination = AddSigned(
        codeAddress + offset + instructionSize,
        displacement);
    if (!destination.has_value()) {
        return std::nullopt;
    }

    const auto registerExtension =
        static_cast<std::uint8_t>((rex & 0x04U) != 0U ? 8U : 0U);
    return RipScalarInstruction{
        instructionSize,
        static_cast<std::uint8_t>(((modrm >> 3U) & 0x07U) |
                                  registerExtension),
        destination.value(),
    };
}

}  // namespace

std::vector<std::size_t> FindRipRelativeLeaReferences(
    const std::span<const std::uint8_t> code,
    const std::uintptr_t codeAddress,
    const std::uintptr_t target,
    const std::size_t maximumMatches) {
    std::vector<std::size_t> matches;
    if (maximumMatches == 0U || code.size() < kRipLeaSize) {
        return matches;
    }

    for (std::size_t offset = 0U;
         offset <= code.size() - kRipLeaSize;
         ++offset) {
        const std::uint8_t rex = code[offset];
        const std::uint8_t modrm = code[offset + 2U];
        if (rex < 0x48U || rex > 0x4FU ||
            code[offset + 1U] != 0x8DU ||
            (modrm & 0xC7U) != 0x05U) {
            continue;
        }

        std::int32_t displacement = 0;
        std::memcpy(
            &displacement,
            code.data() + offset + 3U,
            sizeof(displacement));
        if (codeAddress > std::numeric_limits<std::uintptr_t>::max() - offset ||
            codeAddress + offset >
                std::numeric_limits<std::uintptr_t>::max() - kRipLeaSize) {
            continue;
        }
        const auto resolved = AddSigned(
            codeAddress + offset + kRipLeaSize,
            displacement);
        if (resolved == target) {
            matches.push_back(offset);
            if (matches.size() >= maximumMatches) {
                break;
            }
        }
    }
    return matches;
}

std::vector<StartupMarkerStore> FindStartupMarkerStores(
    const std::span<const std::uint8_t> functionCode,
    const std::uintptr_t functionAddress,
    const std::size_t maximumMatches) {
    std::vector<StartupMarkerStore> matches;
    if (maximumMatches == 0U || functionCode.empty()) {
        return matches;
    }

    const std::size_t firstStoreOffset =
        functionCode.size() > kMaximumStoreDistanceFromFunctionEnd
            ? functionCode.size() - kMaximumStoreDistanceFromFunctionEnd
            : 0U;
    for (std::size_t storeOffset = firstStoreOffset;
         storeOffset < functionCode.size();
         ++storeOffset) {
        const auto store = DecodeRipScalarInstruction(
            functionCode, storeOffset, functionAddress, 0x11U);
        if (!store.has_value()) {
            continue;
        }

        const std::size_t sequenceStart =
            storeOffset > kMaximumTimingSequenceBytes
                ? storeOffset - kMaximumTimingSequenceBytes
                : 0U;
        std::optional<std::size_t> multiplyOffset;
        std::optional<std::size_t> addOffset;
        for (std::size_t candidateOffset = sequenceStart;
             candidateOffset < storeOffset;
             ++candidateOffset) {
            const auto multiply = DecodeRipScalarInstruction(
                functionCode, candidateOffset, functionAddress, 0x59U);
            if (multiply.has_value() &&
                multiply->xmmRegister == store->xmmRegister) {
                multiplyOffset = candidateOffset;
                addOffset.reset();
                continue;
            }

            const auto add = DecodeRipScalarInstruction(
                functionCode, candidateOffset, functionAddress, 0x58U);
            if (add.has_value() &&
                add->xmmRegister == store->xmmRegister &&
                multiplyOffset.has_value() &&
                multiplyOffset.value() < candidateOffset) {
                addOffset = candidateOffset;
            }
        }

        if (!multiplyOffset.has_value() || !addOffset.has_value()) {
            continue;
        }
        matches.push_back(StartupMarkerStore{
            storeOffset,
            store->destination,
        });
        if (matches.size() >= maximumMatches) {
            break;
        }
    }
    return matches;
}

}  // namespace rsl
