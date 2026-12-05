#include <Windows.h>

#include <cstdint>

struct SigningKeys {
    std::uint64_t function;
    std::int32_t size;
    std::uint32_t padding;
};

extern "C" SigningKeys* SigningKeysGetter();
extern "C" void SignalPostStartupScreenComplete();

// The elevated AppCert test runner checks this export without executing it, so
// a mistyped command cannot launch the user's real game as the test fixture.
extern "C" __declspec(dllexport) std::uint32_t RslSyntheticMockTargetV1() noexcept {
    return 1U;
}

int wmain() {
    SigningKeys* const keys = SigningKeysGetter();
    if (keys == nullptr || keys->function != 0U || keys->size != 0) {
        return 7;
    }

    SignalPostStartupScreenComplete();

    // The parent monitor must observe the marker and restore the getter. Set
    // recognizable delegate data before every probe: the patched getter clears
    // it, while the restored original getter returns it unchanged.
    constexpr std::uint64_t restoredProbeValue = 0x123456789ABCDEF0ULL;
    for (unsigned int attempt = 0U; attempt < 5000U; ++attempt) {
        keys->function = restoredProbeValue;
        keys->size = 1;
        SigningKeys* const current = SigningKeysGetter();
        if (current == keys &&
            current->function == restoredProbeValue &&
            current->size == 1) {
            return 0;
        }
        Sleep(1U);
    }
    return 8;
}
