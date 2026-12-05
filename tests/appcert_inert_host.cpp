#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

class ChildProcess final {
public:
    ~ChildProcess() {
        if (thread_ != nullptr) {
            (void)CloseHandle(thread_);
        }
        if (process_ != nullptr) {
            (void)CloseHandle(process_);
        }
    }
    ChildProcess() = default;
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    void Assign(const PROCESS_INFORMATION& information) noexcept {
        process_ = information.hProcess;
        thread_ = information.hThread;
    }
    [[nodiscard]] HANDLE process() const noexcept { return process_; }

private:
    HANDLE process_ = nullptr;
    HANDLE thread_ = nullptr;
};

bool LaunchAndExpectExit(
    const std::wstring& path,
    const DWORD expectedExitCode,
    const wchar_t* phase) {
    if (path.find(L'"') != std::wstring::npos) {
        return false;
    }
    std::wstring commandLine = L"\"" + path + L"\"";
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION information{};
    if (CreateProcessW(
            path.c_str(), mutableCommandLine.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &information) == FALSE) {
        std::wcerr << phase << L": CreateProcessW failed: " << GetLastError() << L'\n';
        return false;
    }
    ChildProcess child;
    child.Assign(information);
    const DWORD wait = WaitForSingleObject(child.process(), 10000U);
    DWORD exitCode = STILL_ACTIVE;
    if (wait != WAIT_OBJECT_0 ||
        GetExitCodeProcess(child.process(), &exitCode) == FALSE ||
        exitCode != expectedExitCode) {
        std::wcerr << phase << L": child exit code was " << exitCode
                   << L", expected " << expectedExitCode << L'\n';
        if (wait == WAIT_TIMEOUT) {
            (void)TerminateProcess(child.process(), 0xEEU);
        }
        return false;
    }
    return true;
}

bool ReadNativeFunctionCode(
    const char* functionName,
    std::array<std::byte, 16>& output) noexcept {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return false;
    }
    const FARPROC procedure = GetProcAddress(ntdll, functionName);
    if (procedure == nullptr) {
        return false;
    }
    void* address = nullptr;
    static_assert(sizeof(address) == sizeof(procedure));
    std::memcpy(&address, &procedure, sizeof(address));
    std::memcpy(output.data(), address, output.size());
    return true;
}

bool NormalizePath(const std::wstring& input, std::wstring& output) {
    std::array<wchar_t, 32768> buffer{};
    const DWORD length = GetFullPathNameW(
        input.c_str(), static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
    if (length == 0U || length >= buffer.size()) {
        return false;
    }
    output.assign(buffer.data(), length);
    return true;
}

bool PathsEqual(const std::wstring& left, const std::wstring& right) {
    std::wstring normalizedLeft;
    std::wstring normalizedRight;
    if (!NormalizePath(left, normalizedLeft) || !NormalizePath(right, normalizedRight) ||
        normalizedLeft.size() > static_cast<std::size_t>(INT_MAX) ||
        normalizedRight.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    return CompareStringOrdinal(
               normalizedLeft.data(), static_cast<int>(normalizedLeft.size()),
               normalizedRight.data(), static_cast<int>(normalizedRight.size()), TRUE) ==
           CSTR_EQUAL;
}

HMODULE FindExpectedModule(const std::wstring& expectedPath) {
    const HMODULE module = GetModuleHandleW(L"RivalsSkinLoader.dll");
    if (module == nullptr) {
        return nullptr;
    }
    std::array<wchar_t, 32768> actualPath{};
    const DWORD length = GetModuleFileNameW(
        module, actualPath.data(), static_cast<DWORD>(actualPath.size()));
    if (length == 0U || length >= actualPath.size() ||
        !PathsEqual(expectedPath, std::wstring(actualPath.data(), length))) {
        return nullptr;
    }
    return module;
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    const bool directLoad = argc == 5 &&
                            std::wstring_view(argv[1]) == L"--direct-load";
    if ((!directLoad && argc != 4) || (directLoad && argc != 5)) {
        std::wcerr
            << L"expected [--direct-load] Debug DLL, no-op child, and mock target paths\n";
        return 2;
    }
    const int offset = directLoad ? 1 : 0;
    const std::wstring dllPath(argv[1 + offset]);
    const std::wstring noOpPath(argv[2 + offset]);
    const std::wstring mockGamePath(argv[3 + offset]);

    std::array<std::byte, 16> createCodeBefore{};
    std::array<std::byte, 16> resumeCodeBefore{};
    if (!ReadNativeFunctionCode("NtCreateUserProcess", createCodeBefore) ||
        !ReadNativeFunctionCode("NtResumeThread", resumeCodeBefore)) {
        return 3;
    }

    HMODULE directModule = nullptr;
    if (directLoad) {
        directModule = LoadLibraryW(dllPath.c_str());
        if (directModule == nullptr) {
            std::wcerr << L"direct LoadLibraryW failed: " << GetLastError() << L'\n';
            return 4;
        }
        if (GetProcAddress(directModule, "RslDebugTestApiVersion") == nullptr) {
            std::wcout << L"Debug marker is absent; inert-host probe skipped\n";
            return 77;
        }
    } else if (!LaunchAndExpectExit(noOpPath, 0U, L"AppCert prime")) {
        return 5;
    }

    const HMODULE appCertModule = FindExpectedModule(dllPath);
    const bool expectedModuleLoaded = appCertModule != nullptr &&
        GetProcAddress(appCertModule, "RslDebugTestApiVersion") != nullptr;

    std::array<std::byte, 16> createCodeAfter{};
    std::array<std::byte, 16> resumeCodeAfter{};
    const bool hooksStayedUntouched =
        ReadNativeFunctionCode("NtCreateUserProcess", createCodeAfter) &&
        ReadNativeFunctionCode("NtResumeThread", resumeCodeAfter) &&
        createCodeAfter == createCodeBefore &&
        resumeCodeAfter == resumeCodeBefore;

    // Do this even after a module/hook validation failure. If an unintended
    // host unloaded an AppCert module and left Windows' cached callback
    // dangling, this second process creation is the crash-reproduction step.
    const bool secondCreationPassed =
        LaunchAndExpectExit(noOpPath, 0U, L"post-load child");
    // The child basename alone must not trigger patching. The synthetic target
    // returns 7 while unpatched, proving this non-parent could not alter it.
    const bool targetFromWrongParentStayedUnpatched =
        LaunchAndExpectExit(mockGamePath, 7U, L"target from non-parent");
    if (!expectedModuleLoaded) {
        std::wcerr << L"expected AppCert DLL did not remain mapped in inert host\n";
        return 6;
    }
    if (!hooksStayedUntouched) {
        std::wcerr << L"native process hooks changed in a non-parent host\n";
        return 7;
    }
    if (!secondCreationPassed) {
        return 8;
    }
    if (!targetFromWrongParentStayedUnpatched) {
        return 9;
    }

    (void)directModule;
    std::wcout
        << L"non-parent AppCert host stayed inert, including for an exact target child\n";
    return 0;
}
