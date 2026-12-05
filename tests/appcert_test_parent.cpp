#include <Windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

constexpr DWORD kChildTimeoutMilliseconds = 10000U;
using AppCertNotifyFn = LONG(WINAPI*)(LPCWSTR, DWORD);
AppCertNotifyFn g_directNotify = nullptr;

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

    [[nodiscard]] HANDLE process() const noexcept { return process_; }

    void Assign(const PROCESS_INFORMATION& information) noexcept {
        process_ = information.hProcess;
        thread_ = information.hThread;
    }

private:
    HANDLE process_ = nullptr;
    HANDLE thread_ = nullptr;
};

bool HasQuote(const std::wstring_view value) noexcept {
    return value.find(L'"') != std::wstring_view::npos;
}

bool StartChild(
    const std::wstring& path,
    const DWORD flags,
    ChildProcess& child) {
    if (path.empty() || HasQuote(path)) {
        std::wcerr << L"invalid child path\n";
        return false;
    }

    std::wstring commandLine = L"\"" + path + L"\"";
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION information{};
    if (g_directNotify != nullptr &&
        g_directNotify(path.c_str(), 1U) != 0) {
        std::wcerr << L"synthetic AppCert callback rejected " << path << L'\n';
        return false;
    }
    if (CreateProcessW(
            path.c_str(), mutableCommandLine.data(), nullptr, nullptr, FALSE,
            flags | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &information) == FALSE) {
        std::wcerr << L"CreateProcessW failed for " << path << L": "
                   << GetLastError() << L'\n';
        return false;
    }
    child.Assign(information);
    return true;
}

void TerminateTestChild(ChildProcess& child) noexcept {
    if (child.process() != nullptr) {
        (void)TerminateProcess(child.process(), 0xEEU);
        (void)WaitForSingleObject(child.process(), 2000U);
    }
}

bool WaitForCleanExit(
    ChildProcess& child,
    const std::wstring_view phase) {
    const DWORD wait = WaitForSingleObject(child.process(), kChildTimeoutMilliseconds);
    if (wait != WAIT_OBJECT_0) {
        std::wcerr << phase << L": child wait failed or timed out (result "
                   << wait << L")\n";
        TerminateTestChild(child);
        return false;
    }

    DWORD exitCode = STILL_ACTIVE;
    if (GetExitCodeProcess(child.process(), &exitCode) == FALSE) {
        std::wcerr << phase << L": GetExitCodeProcess failed: "
                   << GetLastError() << L'\n';
        return false;
    }
    if (exitCode != 0U) {
        std::wcerr << phase << L": child exit code was " << exitCode << L'\n';
        return false;
    }
    return true;
}

bool LaunchAndWait(
    const std::wstring& path,
    const std::wstring_view phase) {
    ChildProcess child;
    return StartChild(path, 0U, child) && WaitForCleanExit(child, phase);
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

HMODULE WaitForExpectedAppCert(const std::wstring& expectedPath) {
    for (int attempt = 0; attempt < 500; ++attempt) {
        const HMODULE module = GetModuleHandleW(L"RivalsSkinLoader.dll");
        if (module != nullptr) {
            std::array<wchar_t, 32768> actualPath{};
            const DWORD length = GetModuleFileNameW(
                module, actualPath.data(), static_cast<DWORD>(actualPath.size()));
            if (length == 0U || length >= actualPath.size()) {
                return nullptr;
            }
            if (!PathsEqual(expectedPath, std::wstring(actualPath.data(), length))) {
                std::wcerr << L"loaded AppCert path was not the expected Debug DLL: "
                           << actualPath.data() << L'\n';
                return nullptr;
            }
            return module;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return nullptr;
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
    std::memcpy(output.data(), procedure, output.size());
    return true;
}

bool RunConcurrentStress(const std::wstring& mockGamePath) {
    std::atomic<int> failures{0};
    std::array<std::thread, 4> workers;
    for (auto& worker : workers) {
        worker = std::thread([&]() {
            for (int iteration = 0; iteration < 4; ++iteration) {
                if (!LaunchAndWait(mockGamePath, L"concurrent stress target")) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }
    return failures.load(std::memory_order_relaxed) == 0;
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    const bool directLoad = argc == 5 &&
                            std::wstring_view(argv[1]) == L"--direct-load";
    if ((!directLoad && argc != 4) || (directLoad && argc != 5)) {
        std::wcerr
            << L"expected [--direct-load] Debug AppCert DLL, mock target, "
               L"and no-op child paths\n";
        return 2;
    }

    const int pathOffset = directLoad ? 1 : 0;
    const std::wstring appCertPath(argv[1 + pathOffset]);
    const std::wstring mockGamePath(argv[2 + pathOffset]);
    const std::wstring noOpPath(argv[3 + pathOffset]);

    std::array<std::byte, 16> createCodeBefore{};
    std::array<std::byte, 16> resumeCodeBefore{};
    if (!ReadNativeFunctionCode("NtCreateUserProcess", createCodeBefore) ||
        !ReadNativeFunctionCode("NtResumeThread", resumeCodeBefore)) {
        return 9;
    }

    HMODULE directlyLoadedModule = nullptr;
    if (directLoad) {
        std::wcout
            << L"[1/6] directly loading and simulating the AppCert callback\n";
        directlyLoadedModule = LoadLibraryW(appCertPath.c_str());
        if (directlyLoadedModule == nullptr) {
            std::wcerr << L"LoadLibraryW failed: " << GetLastError() << L'\n';
            return 10;
        }
        if (GetProcAddress(directlyLoadedModule, "RslDebugTestApiVersion") == nullptr) {
            std::wcout << L"Debug marker is absent; direct probe is skipped in this configuration\n";
            return 77;
        }
        const FARPROC notifyExport =
            GetProcAddress(directlyLoadedModule, "CreateProcessNotify");
        static_assert(sizeof(g_directNotify) == sizeof(notifyExport));
        std::memcpy(&g_directNotify, &notifyExport, sizeof(g_directNotify));
        if (g_directNotify == nullptr ||
            !LaunchAndWait(mockGamePath, L"synthetic first AppCert target")) {
            return 10;
        }
    } else {
        std::wcout
            << L"[1/6] patching a target on this parent's first process creation\n";
        if (!LaunchAndWait(mockGamePath, L"first-call AppCert target")) {
            return 10;
        }
    }

    std::wcout << L"[2/6] checking AppCert load and transient-hook retirement\n";
    const HMODULE appCertModule = WaitForExpectedAppCert(appCertPath);
    if (appCertModule == nullptr) {
        std::wcerr << L"the expected AppCert DLL was not loaded in the probe parent\n";
        return 11;
    }
    if (GetProcAddress(appCertModule, "RslDebugTestApiVersion") == nullptr) {
        std::wcerr << L"the loaded DLL does not contain the Debug test marker\n";
        return 17;
    }
    std::array<std::byte, 16> createCodeAfter{};
    std::array<std::byte, 16> resumeCodeAfter{};
    if (!ReadNativeFunctionCode("NtCreateUserProcess", createCodeAfter) ||
        !ReadNativeFunctionCode("NtResumeThread", resumeCodeAfter) ||
        createCodeAfter != createCodeBefore ||
        resumeCodeAfter != resumeCodeBefore) {
        std::wcerr << L"native functions were not restored after the target resume\n";
        return 12;
    }

    std::wcout << L"[3/6] creating an unrelated child with no hook armed\n";
    if (!LaunchAndWait(noOpPath, L"unrelated child")) {
        return 13;
    }

    std::wcout << L"[4/6] rearming, patching, and retiring another target\n";
    if (!LaunchAndWait(mockGamePath, L"normal target")) {
        return 14;
    }

    std::wcout << L"[5/6] stress-running 12 transiently hooked targets\n";
    for (int iteration = 0; iteration < 12; ++iteration) {
        if (!LaunchAndWait(mockGamePath, L"stress target")) {
            std::wcerr << L"stress iteration " << iteration + 1 << L" failed\n";
            return 16;
        }
    }

    std::wcout << L"[6/6] patching 16 targets from four concurrent callbacks\n";
    if (!RunConcurrentStress(mockGamePath)) {
        return 18;
    }

    std::wcout << L"all AppCert parent and remote-patching phases passed\n";
    // The VEH and AppCert callback have process lifetime even though the native
    // resume instruction is restored between matching child launches.
    (void)directlyLoadedModule;
    return 0;
}
