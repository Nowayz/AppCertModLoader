#include "common/constants.hpp"
#include "installer/pe_verify.hpp"

#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr wchar_t kTestValueName[] = L"RivalsSkinLoaderDebugTest";
constexpr DWORD kParentTimeoutMilliseconds = 60000U;

class ModuleHandle final {
public:
    explicit ModuleHandle(const HMODULE value = nullptr) noexcept : value_(value) {}
    ~ModuleHandle() {
        if (value_ != nullptr) {
            (void)FreeLibrary(value_);
        }
    }
    ModuleHandle(const ModuleHandle&) = delete;
    ModuleHandle& operator=(const ModuleHandle&) = delete;
    [[nodiscard]] HMODULE get() const noexcept { return value_; }

private:
    HMODULE value_;
};

class KernelHandle final {
public:
    explicit KernelHandle(const HANDLE value = nullptr) noexcept : value_(value) {}
    ~KernelHandle() {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) {
            (void)CloseHandle(value_);
        }
    }
    KernelHandle(const KernelHandle&) = delete;
    KernelHandle& operator=(const KernelHandle&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    [[nodiscard]] bool valid() const noexcept {
        return value_ != nullptr && value_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE value_;
};

class RegistryValueGuard final {
public:
    explicit RegistryValueGuard(const HKEY key) noexcept : key_(key) {}
    ~RegistryValueGuard() {
        if (active_) {
            (void)RegDeleteValueW(key_, kTestValueName);
            (void)RegFlushKey(key_);
        }
        if (key_ != nullptr) {
            (void)RegCloseKey(key_);
        }
    }
    RegistryValueGuard(const RegistryValueGuard&) = delete;
    RegistryValueGuard& operator=(const RegistryValueGuard&) = delete;

    [[nodiscard]] LONG Register(const std::wstring& dllPath) noexcept {
        const auto byteLength =
            (static_cast<unsigned long long>(dllPath.size()) + 1ULL) * sizeof(wchar_t);
        if (byteLength > std::numeric_limits<DWORD>::max()) {
            return ERROR_FILENAME_EXCED_RANGE;
        }
        const LONG result = RegSetValueExW(
            key_, kTestValueName, 0U, REG_SZ,
            reinterpret_cast<const BYTE*>(dllPath.c_str()),
            static_cast<DWORD>(byteLength));
        if (result == ERROR_SUCCESS) {
            active_ = true;
        }
        return result;
    }

    [[nodiscard]] LONG Flush() const noexcept {
        return RegFlushKey(key_);
    }

    [[nodiscard]] LONG Cleanup() noexcept {
        if (!active_) {
            return ERROR_SUCCESS;
        }
        const LONG deletion = RegDeleteValueW(key_, kTestValueName);
        if (deletion != ERROR_SUCCESS && deletion != ERROR_FILE_NOT_FOUND) {
            return deletion;
        }
        active_ = false;
        return RegFlushKey(key_);
    }

private:
    HKEY key_ = nullptr;
    bool active_ = false;
};

bool HasQuote(const std::wstring_view value) noexcept {
    return value.find(L'"') != std::wstring_view::npos;
}

bool CanonicalExistingFile(const wchar_t* input, std::wstring& output) {
    if (input == nullptr || input[0] == L'\0' || HasQuote(input)) {
        return false;
    }
    std::array<wchar_t, 32768> buffer{};
    const DWORD length = GetFullPathNameW(
        input, static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
    if (length == 0U || length >= buffer.size()) {
        return false;
    }
    const DWORD attributes = GetFileAttributesW(buffer.data());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
        return false;
    }
    output.assign(buffer.data(), length);
    return true;
}

bool HasMarkerExport(const std::wstring& imagePath, const char* markerName) {
    // DONT_RESOLVE_DLL_REFERENCES maps the image for export inspection without
    // running DllMain or resolving imports. The marker is never invoked.
    const ModuleHandle module(LoadLibraryExW(
        imagePath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES));
    return module.get() != nullptr &&
           GetProcAddress(module.get(), markerName) != nullptr;
}

std::wstring_view BaseName(const std::wstring_view path) noexcept {
    const std::size_t separator = path.find_last_of(L"\\/");
    return separator == std::wstring_view::npos ? path : path.substr(separator + 1U);
}

bool BaseNameEquals(const std::wstring& path, const wchar_t* expected) noexcept {
    const std::wstring_view name = BaseName(path);
    const std::wstring_view wanted(expected);
    if (name.size() > static_cast<std::size_t>(INT_MAX) ||
        wanted.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    return CompareStringOrdinal(
               name.data(), static_cast<int>(name.size()),
               wanted.data(), static_cast<int>(wanted.size()), TRUE) == CSTR_EQUAL;
}

bool ConfigureKillOnCloseJob(const HANDLE job) noexcept {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    return SetInformationJobObject(
               job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE;
}

std::wstring Quote(const std::wstring& value) {
    return L"\"" + value + L"\"";
}

bool StartProbeParent(
    const std::wstring& parentPath,
    const std::wstring& dllPath,
    const std::wstring& mockGamePath,
    const std::wstring& noOpPath,
    PROCESS_INFORMATION& information) {
    std::wstring commandLine = Quote(parentPath) + L" " + Quote(dllPath) + L" " +
                               Quote(mockGamePath) + L" " + Quote(noOpPath);
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    return CreateProcessW(
               parentPath.c_str(), mutableCommandLine.data(), nullptr, nullptr, FALSE,
               CREATE_SUSPENDED, nullptr, nullptr, &startup,
               &information) != FALSE;
}

bool StartInertHost(
    const std::wstring& inertHostPath,
    const std::wstring& dllPath,
    const std::wstring& noOpPath,
    const std::wstring& mockGamePath,
    PROCESS_INFORMATION& information) {
    std::wstring commandLine = Quote(inertHostPath) + L" " + Quote(dllPath) +
                               L" " + Quote(noOpPath) + L" " + Quote(mockGamePath);
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    return CreateProcessW(
               inertHostPath.c_str(), mutableCommandLine.data(), nullptr, nullptr, FALSE,
               CREATE_SUSPENDED, nullptr, nullptr, &startup, &information) != FALSE;
}

bool RunContainedProcess(
    const HANDLE job,
    const PROCESS_INFORMATION& information,
    const wchar_t* label,
    const DWORD timeout) {
    const KernelHandle process(information.hProcess);
    const KernelHandle thread(information.hThread);
    if (AssignProcessToJobObject(job, process.get()) == FALSE) {
        std::wcerr << L"could not assign " << label << L" to its cleanup job: "
                   << GetLastError() << L'\n';
        (void)TerminateProcess(process.get(), 0xEEU);
        return false;
    }
    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        std::wcerr << L"could not resume " << label << L": "
                   << GetLastError() << L'\n';
        (void)TerminateJobObject(job, 0xEEU);
        return false;
    }

    const DWORD wait = WaitForSingleObject(process.get(), timeout);
    DWORD exitCode = STILL_ACTIVE;
    if (wait != WAIT_OBJECT_0 || GetExitCodeProcess(process.get(), &exitCode) == FALSE) {
        std::wcerr << label << L" timed out or could not be inspected\n";
        (void)TerminateJobObject(job, 0xEEU);
        return false;
    }
    if (exitCode != 0U) {
        std::wcerr << label << L" failed with exit code " << exitCode << L'\n';
        return false;
    }
    return true;
}

bool StartCleanupWatchdog(const std::wstring& watchdogPath) {
    HANDLE rawRunnerHandle = nullptr;
    if (DuplicateHandle(
            GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
            &rawRunnerHandle, SYNCHRONIZE, TRUE, 0U) == FALSE) {
        std::wcerr << L"could not create the watchdog's runner handle: "
                   << GetLastError() << L'\n';
        return false;
    }
    const KernelHandle runnerHandle(rawRunnerHandle);

    const auto numericHandle = reinterpret_cast<std::uintptr_t>(runnerHandle.get());
    std::wstring commandLine = Quote(watchdogPath) + L" " +
                               std::to_wstring(numericHandle);
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION information{};
    if (CreateProcessW(
            watchdogPath.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &information) == FALSE) {
        std::wcerr << L"could not start the cleanup watchdog: "
                   << GetLastError() << L'\n';
        return false;
    }
    const KernelHandle watchdogProcess(information.hProcess);
    const KernelHandle watchdogThread(information.hThread);
    if (WaitForSingleObject(watchdogProcess.get(), 100U) != WAIT_TIMEOUT) {
        std::wcerr << L"cleanup watchdog exited before the test started\n";
        return false;
    }
    return true;
}

void PrintEmergencyCleanup() {
    std::wcerr
        << L"IMPORTANT: automatic cleanup failed. Run this in an elevated terminal:\n"
        << L"reg.exe delete \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls\" "
           L"/v \"RivalsSkinLoaderDebugTest\" /f\n";
}

}  // namespace

int wmain(const int argc, wchar_t** argv) {
    if (argc != 7) {
        std::wcerr
            << L"usage: RslAppCertDebugRunner.exe <Debug DLL> <inert host> "
               L"<probe parent> <mock target> <no-op child> <cleanup watchdog>\n";
        return 2;
    }

    std::wstring dllPath;
    std::wstring inertHostPath;
    std::wstring parentPath;
    std::wstring mockGamePath;
    std::wstring noOpPath;
    std::wstring watchdogPath;
    if (!CanonicalExistingFile(argv[1], dllPath) ||
        !CanonicalExistingFile(argv[2], inertHostPath) ||
        !CanonicalExistingFile(argv[3], parentPath) ||
        !CanonicalExistingFile(argv[4], mockGamePath) ||
        !CanonicalExistingFile(argv[5], noOpPath) ||
        !CanonicalExistingFile(argv[6], watchdogPath)) {
        std::wcerr << L"all six arguments must be existing files with unambiguous paths\n";
        return 3;
    }
    if (!BaseNameEquals(dllPath, L"RivalsSkinLoader.dll") ||
        !BaseNameEquals(inertHostPath, L"RslAppCertInertHost.exe") ||
        !BaseNameEquals(parentPath, L"RslAppCertTestParent.exe") ||
        !BaseNameEquals(mockGamePath, L"Marvel-Win64-Shipping.exe") ||
        !BaseNameEquals(noOpPath, L"RslNoopChild.exe") ||
        !BaseNameEquals(watchdogPath, L"RslAppCertCleanupWatchdog.exe")) {
        std::wcerr << L"test artifacts must retain their expected filenames\n";
        return 3;
    }

    const rsl::installer::PeVerification verification =
        rsl::installer::VerifyAppCertDll(dllPath);
    if (!verification.valid) {
        std::wcerr << L"candidate DLL rejected: " << verification.detail << L'\n';
        return 4;
    }
    if (!HasMarkerExport(dllPath, "RslDebugTestApiVersion")) {
        std::wcerr << L"candidate DLL is not a Debug AppCert-test build\n";
        return 5;
    }
    if (!HasMarkerExport(mockGamePath, "RslSyntheticMockTargetV1")) {
        std::wcerr << L"refusing to launch a target that is not the synthetic mock game\n";
        return 5;
    }

    HKEY rawKey = nullptr;
    const LONG openResult = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE, rsl::kAppCertRegistryPath, 0U, nullptr,
        REG_OPTION_NON_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
        nullptr, &rawKey, nullptr);
    if (openResult != ERROR_SUCCESS) {
        std::wcerr << L"cannot open the 64-bit AppCertDlls key (error "
                   << openResult << L"); run this Debug runner elevated\n";
        return 7;
    }
    RegistryValueGuard registration(rawKey);

    DWORD valueCount = 0U;
    const LONG queryResult = RegQueryInfoKeyW(
        rawKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        &valueCount, nullptr, nullptr, nullptr, nullptr);
    if (queryResult != ERROR_SUCCESS) {
        std::wcerr << L"cannot inspect existing AppCert values (error "
                   << queryResult << L")\n";
        return 8;
    }
    if (valueCount != 0U) {
        std::wcerr << L"refusing to test: AppCertDlls already contains "
                   << valueCount << L" value(s); no registry data was changed\n";
        return 9;
    }

    const KernelHandle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.valid() || !ConfigureKillOnCloseJob(job.get())) {
        std::wcerr << L"cannot create the cleanup job object: " << GetLastError() << L'\n';
        return 12;
    }

    // Start the watchdog while the key is still empty. This first child also
    // makes this runner cache an empty AppCert list, so potentially faulty DLL
    // loading is exercised later in a contained, non-allowlisted inert host.
    if (!StartCleanupWatchdog(watchdogPath)) {
        return 12;
    }

    LONG registryResult = registration.Register(dllPath);
    if (registryResult != ERROR_SUCCESS) {
        std::wcerr << L"cannot write the temporary test value (error "
                   << registryResult << L")\n";
        return 10;
    }
    registryResult = registration.Flush();
    if (registryResult != ERROR_SUCCESS) {
        std::wcerr << L"cannot flush the temporary test value (error "
                   << registryResult << L")\n";
        const LONG cleanupResult = registration.Cleanup();
        if (cleanupResult != ERROR_SUCCESS) {
            PrintEmergencyCleanup();
        }
        return 11;
    }

    DWORD registeredValueCount = 0U;
    registryResult = RegQueryInfoKeyW(
        rawKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        &registeredValueCount, nullptr, nullptr, nullptr, nullptr);
    if (registryResult != ERROR_SUCCESS || registeredValueCount != 1U) {
        std::wcerr << L"AppCertDlls changed concurrently; aborting the test\n";
        const LONG cleanupResult = registration.Cleanup();
        if (cleanupResult != ERROR_SUCCESS) {
            PrintEmergencyCleanup();
            return 30;
        }
        return 11;
    }

    std::wcout << L"temporary AppCert value registered; starting isolated probe tree\n";

    PROCESS_INFORMATION inertHost{};
    bool inertHostPassed = false;
    if (!StartInertHost(
            inertHostPath, dllPath, noOpPath, mockGamePath, inertHost)) {
        std::wcerr << L"could not start the non-allowlisted inert host: "
                   << GetLastError() << L'\n';
    } else {
        inertHostPassed = RunContainedProcess(
            job.get(), inertHost, L"non-allowlisted inert host", 15000U);
    }

    bool parentPassed = false;
    if (inertHostPassed) {
        PROCESS_INFORMATION parent{};
        if (!StartProbeParent(
                parentPath, dllPath, mockGamePath, noOpPath, parent)) {
            std::wcerr << L"could not start the AppCert probe parent: "
                       << GetLastError() << L'\n';
        } else {
            parentPassed = RunContainedProcess(
                job.get(), parent, L"allowlisted probe parent",
                kParentTimeoutMilliseconds);
        }
    }
    const bool probePassed = inertHostPassed && parentPassed;

    const LONG cleanupResult = registration.Cleanup();
    if (cleanupResult != ERROR_SUCCESS) {
        std::wcerr << L"failed to remove/flush the temporary AppCert value (error "
                   << cleanupResult << L")\n";
        PrintEmergencyCleanup();
        return 30;
    }
    std::wcout << L"temporary AppCert value removed\n";

    if (!probePassed) {
        return 20;
    }
    std::wcout << L"real AppCert loading, inert-host behavior, and patching tests passed\n";
    return 0;
}
