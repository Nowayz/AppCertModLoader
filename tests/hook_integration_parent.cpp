#include <Windows.h>

#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using AppCertNotifyFn = LONG(WINAPI*)(LPCWSTR, DWORD);

bool ReadNativeFunctionCode(
    const char* functionName,
    std::array<unsigned char, 16>& output) noexcept {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return false;
    }
    const FARPROC procedure = GetProcAddress(ntdll, functionName);
    if (procedure == nullptr) {
        return false;
    }
    std::memcpy(output.data(), procedure, output.size());
    return true;
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    if (argc != 3) {
        std::wcerr << L"expected AppCert DLL and mock child paths\n";
        return 2;
    }

    std::array<unsigned char, 16> createCodeBefore{};
    std::array<unsigned char, 16> resumeCodeBefore{};
    if (!ReadNativeFunctionCode("NtCreateUserProcess", createCodeBefore) ||
        !ReadNativeFunctionCode("NtResumeThread", resumeCodeBefore)) {
        return 3;
    }

    const HMODULE appCert = LoadLibraryW(argv[1]);
    if (appCert == nullptr) {
        std::wcerr << L"LoadLibraryW failed: " << GetLastError() << L'\n';
        return 4;
    }
    AppCertNotifyFn notify = nullptr;
    const FARPROC notifyExport = GetProcAddress(appCert, "CreateProcessNotify");
    static_assert(sizeof(notify) == sizeof(notifyExport));
    std::memcpy(&notify, &notifyExport, sizeof(notify));
    if (notify == nullptr || notify(argv[2], 1U) != 0) {
        std::wcerr << L"could not arm the synthetic AppCert callback\n";
        return 5;
    }

    std::wstring commandLine = L"\"" + std::wstring(argv[2]) + L"\"";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (CreateProcessW(
            argv[2], mutableCommand.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) == FALSE) {
        std::wcerr << L"CreateProcessW failed: " << GetLastError() << L'\n';
        return 6;
    }

    const DWORD wait = WaitForSingleObject(process.hProcess, 10000U);
    DWORD exitCode = STILL_ACTIVE;
    const BOOL gotExitCode = GetExitCodeProcess(process.hProcess, &exitCode);
    (void)CloseHandle(process.hThread);
    (void)CloseHandle(process.hProcess);

    if (wait != WAIT_OBJECT_0 || gotExitCode == FALSE) {
        std::wcerr << L"mock child did not complete\n";
        return 7;
    }
    if (exitCode != 0U) {
        std::wcerr << L"mock getter remained unpatched; exit code " << exitCode << L'\n';
        return 8;
    }

    std::array<unsigned char, 16> createCodeAfter{};
    std::array<unsigned char, 16> resumeCodeAfter{};
    if (!ReadNativeFunctionCode("NtCreateUserProcess", createCodeAfter) ||
        !ReadNativeFunctionCode("NtResumeThread", resumeCodeAfter) ||
        createCodeAfter != createCodeBefore ||
        resumeCodeAfter != resumeCodeBefore) {
        std::wcerr << L"transient native hook was not fully retired\n";
        return 9;
    }

    // Do not call FreeLibrary: the installed VEH and AppCert callback both have
    // process lifetime even though the NtResumeThread byte is restored.
    (void)appCert;
    std::wcout << L"transient AppCert resume patch integration passed\n";
    return 0;
}
