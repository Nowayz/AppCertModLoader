#include "installer/pe_verify.hpp"

#include <iostream>
#include <string_view>

int wmain(const int argc, wchar_t** argv) {
    if (argc != 2 && argc != 3) {
        std::wcerr << L"expected a file path and optional --expect-invalid\n";
        return 2;
    }
    const auto result = rsl::installer::VerifyAppCertDll(argv[1]);
    const bool expectInvalid = argc == 3 && std::wstring_view(argv[2]) == L"--expect-invalid";
    if (result.valid == expectInvalid) {
        std::wcerr << result.detail << L'\n';
        return 1;
    }
    std::wcout << result.detail << L'\n';
    return 0;
}
