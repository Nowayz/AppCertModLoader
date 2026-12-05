#include "common/constants.hpp"

#include <Windows.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>

namespace {

constexpr wchar_t kTestValueName[] = L"RivalsSkinLoaderDebugTest";

LONG RemoveTestValue() noexcept {
    HKEY key = nullptr;
    const LONG openResult = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, rsl::kAppCertRegistryPath, 0U,
        KEY_SET_VALUE | KEY_WOW64_64KEY, &key);
    if (openResult == ERROR_FILE_NOT_FOUND) {
        return ERROR_SUCCESS;
    }
    if (openResult != ERROR_SUCCESS) {
        return openResult;
    }

    const LONG deletion = RegDeleteValueW(key, kTestValueName);
    const LONG flush = RegFlushKey(key);
    (void)RegCloseKey(key);
    if (deletion != ERROR_SUCCESS && deletion != ERROR_FILE_NOT_FOUND) {
        return deletion;
    }
    return flush;
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    HANDLE runner = nullptr;
    if (argc == 2) {
        wchar_t* end = nullptr;
        errno = 0;
        const unsigned long long rawHandle = std::wcstoull(argv[1], &end, 10);
        if (errno == 0 && end != argv[1] && end != nullptr && *end == L'\0' &&
            rawHandle <= std::numeric_limits<std::uintptr_t>::max()) {
            runner = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(rawHandle));
        }
    }

    // Invalid or uninherited handles intentionally fall through to cleanup.
    // That is safer than leaving a machine-wide test value behind.
    if (runner != nullptr && runner != INVALID_HANDLE_VALUE) {
        (void)WaitForSingleObject(runner, INFINITE);
        (void)CloseHandle(runner);
    }

    const LONG result = RemoveTestValue();
    if (result != ERROR_SUCCESS) {
        std::wcerr << L"AppCert cleanup watchdog failed with error " << result << L'\n';
        return 1;
    }
    return 0;
}
