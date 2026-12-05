#include "common/patch_builder.hpp"

#include "common/pattern.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace rsl {
namespace {

constexpr std::array<std::uint8_t, 12> kKeyReturnPattern = {
    0x48, 0x8D, 0x05, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
};
constexpr std::array<std::uint8_t, 12> kKeyReturnMask = {
    1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1,
};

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

bool EncodeRipDisplacement(
    std::array<std::uint8_t, kSigningGetterPatchSize>& patch,
    const std::size_t displacementOffset,
    const std::uintptr_t instructionEnd,
    const std::uintptr_t destination) noexcept {
    if (instructionEnd > static_cast<std::uintptr_t>(std::numeric_limits<std::int64_t>::max()) ||
        destination > static_cast<std::uintptr_t>(std::numeric_limits<std::int64_t>::max())) {
        return false;
    }
    const auto delta = static_cast<std::int64_t>(destination) -
                       static_cast<std::int64_t>(instructionEnd);
    if (delta < std::numeric_limits<std::int32_t>::min() ||
        delta > std::numeric_limits<std::int32_t>::max()) {
        return false;
    }
    const auto displacement = static_cast<std::int32_t>(delta);
    std::memcpy(patch.data() + displacementOffset, &displacement, sizeof(displacement));
    return true;
}

}  // namespace

std::optional<std::uintptr_t> ResolveRelativeCallTarget(
    const std::span<const std::uint8_t> callBytes,
    const std::uintptr_t callAddress) noexcept {
    if (callBytes.size() < 5U || callBytes[0] != 0xE8U ||
        callAddress > std::numeric_limits<std::uintptr_t>::max() - 5U) {
        return std::nullopt;
    }
    std::int32_t displacement = 0;
    std::memcpy(&displacement, callBytes.data() + 1U, sizeof(displacement));
    return AddSigned(callAddress + 5U, displacement);
}

std::optional<std::uintptr_t> FindSigningKeyStorage(
    const std::span<const std::uint8_t> getterBytes,
    const std::uintptr_t getterAddress) noexcept {
    const PatternView pattern{kKeyReturnPattern, kKeyReturnMask};
    std::optional<std::uintptr_t> storage;

    if (getterBytes.size() < kKeyReturnPattern.size()) {
        return std::nullopt;
    }

    for (std::size_t offset = 0;
         offset <= getterBytes.size() - kKeyReturnPattern.size(); ++offset) {
        if (!PatternMatchesAt(getterBytes, offset, pattern)) {
            continue;
        }
        if (getterAddress > std::numeric_limits<std::uintptr_t>::max() - offset - 7U) {
            return std::nullopt;
        }
        std::int32_t displacement = 0;
        std::memcpy(
            &displacement,
            getterBytes.data() + offset + 3U,
            sizeof(displacement));
        const auto candidate = AddSigned(getterAddress + offset + 7U, displacement);
        if (!candidate.has_value()) {
            return std::nullopt;
        }
        if (storage.has_value() && storage.value() != candidate.value()) {
            return std::nullopt;
        }
        storage = candidate;
    }
    return storage;
}

std::optional<std::array<std::uint8_t, kSigningGetterPatchSize>>
BuildSigningGetterPatch(
    const std::uintptr_t getterAddress,
    const std::uintptr_t signingKeyStorage) noexcept {
    if (getterAddress > std::numeric_limits<std::uintptr_t>::max() - kSigningGetterPatchSize ||
        signingKeyStorage > std::numeric_limits<std::uintptr_t>::max() - 8U) {
        return std::nullopt;
    }

    // xor eax,eax
    // mov qword ptr [rip + keys],rax
    // mov qword ptr [rip + keys + 8],rax
    // lea rax,[rip + keys]
    // ret
    //
    // This entirely replaces the first four instructions of the getter. It
    // clears the existing engine-owned delegate on every call, so it stays
    // unbound even if the engine attempts to register a key callback later.
    std::array<std::uint8_t, kSigningGetterPatchSize> patch = {
        0x31, 0xC0,
        0x48, 0x89, 0x05, 0, 0, 0, 0,
        0x48, 0x89, 0x05, 0, 0, 0, 0,
        0x48, 0x8D, 0x05, 0, 0, 0, 0,
        0xC3,
    };

    if (!EncodeRipDisplacement(
            patch, 5U, getterAddress + 9U, signingKeyStorage) ||
        !EncodeRipDisplacement(
            patch, 12U, getterAddress + 16U, signingKeyStorage + 8U) ||
        !EncodeRipDisplacement(
            patch, 19U, getterAddress + 23U, signingKeyStorage)) {
        return std::nullopt;
    }
    return patch;
}

}  // namespace rsl

