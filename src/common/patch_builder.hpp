#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace rsl {

inline constexpr std::size_t kSigningGetterPatchSize = 24U;

[[nodiscard]] std::optional<std::uintptr_t> ResolveRelativeCallTarget(
    std::span<const std::uint8_t> callBytes,
    std::uintptr_t callAddress) noexcept;

[[nodiscard]] std::optional<std::uintptr_t> FindSigningKeyStorage(
    std::span<const std::uint8_t> getterBytes,
    std::uintptr_t getterAddress) noexcept;

[[nodiscard]] std::optional<std::array<std::uint8_t, kSigningGetterPatchSize>>
BuildSigningGetterPatch(
    std::uintptr_t getterAddress,
    std::uintptr_t signingKeyStorage) noexcept;

}  // namespace rsl

