#include "installer/installer.hpp"

#include <Windows.h>

#include <iostream>
#include <string>
#include <string_view>

namespace {

void PrintUsage() {
    std::wcout
        << L"RivalsSkinLoaderInstaller\n\n"
        << L"Usage:\n"
        << L"  RivalsSkinLoaderInstaller install [--dll <path>]\n"
        << L"  RivalsSkinLoaderInstaller uninstall\n"
        << L"  RivalsSkinLoaderInstaller status\n";
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    if (argc < 2) {
        PrintUsage();
        return 2;
    }

    const std::wstring_view command(argv[1]);
    rsl::installer::OperationResult result;
    if (command == L"install") {
        std::wstring dllPath = rsl::installer::DefaultSiblingDllPath();
        if (argc == 4 && std::wstring_view(argv[2]) == L"--dll") {
            dllPath = argv[3];
        } else if (argc != 2) {
            PrintUsage();
            return 2;
        }
        if (dllPath.empty()) {
            std::wcerr << L"Could not resolve the source DLL path.\n";
            return 1;
        }
        result = rsl::installer::Install(dllPath);
    } else if (command == L"uninstall" && argc == 2) {
        result = rsl::installer::Uninstall();
    } else if (command == L"status" && argc == 2) {
        result = rsl::installer::Status();
    } else {
        PrintUsage();
        return 2;
    }

    std::wcout << (result.succeeded ? L"Success: " : L"Error: ")
               << result.detail << L'\n';
    if (result.rebootRequired) {
        std::wcout << L"Reboot required to finish file removal.\n";
    }
    return result.succeeded ? 0 : 1;
}

