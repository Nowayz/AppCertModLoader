#include <cstdint>

struct SigningKeys {
    std::uint64_t function;
    std::int32_t size;
    std::uint32_t padding;
};

extern "C" SigningKeys* SigningKeysGetter();

int wmain() {
    constexpr std::uint64_t originalValue = 0x0123456789ABCDEFULL;
    SigningKeys* const keys = SigningKeysGetter();
    // This fixture succeeds only if the parent skipped patching. It contains a
    // valid signing signature but intentionally has no startup marker.
    return keys != nullptr &&
                   keys->function == originalValue &&
                   keys->size == 1
               ? 0
               : 7;
}
