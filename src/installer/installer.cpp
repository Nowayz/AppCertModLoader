#include "installer/installer.hpp"

#include "common/constants.hpp"
#include "installer/pe_verify.hpp"

#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <array>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <utility>

namespace rsl::installer {
namespace {

OperationResult Result(
    const bool succeeded,
    std::wstring detail,
    const bool rebootRequired = false) {
    return OperationResult{succeeded, rebootRequired, std::move(detail)};
}

std::wstring ErrorText(const wchar_t* operation, const DWORD error) {
    return std::wstring(operation) + L" failed (error " + std::to_wstring(error) + L")";
}

std::optional<std::wstring> ProgramFilesDirectory() {
    PWSTR rawPath = nullptr;
    const HRESULT status = SHGetKnownFolderPath(
        FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &rawPath);
    if (FAILED(status) || rawPath == nullptr) {
        return std::nullopt;
    }
    std::wstring path(rawPath);
    CoTaskMemFree(rawPath);
    return path;
}

std::optional<std::wstring> InstallDirectory() {
    auto programFiles = ProgramFilesDirectory();
    if (!programFiles.has_value()) {
        return std::nullopt;
    }
    return (std::filesystem::path(programFiles.value()) / kProductName).wstring();
}

std::optional<std::wstring> InstalledDllPath() {
    auto directory = InstallDirectory();
    if (!directory.has_value()) {
        return std::nullopt;
    }
    return (std::filesystem::path(directory.value()) / kDllFileName).wstring();
}

bool ApplyRestrictedAcl(const std::wstring& path, DWORD& error) noexcept {
    // Protected DACL: SYSTEM/Admins full control; built-in Users read/execute.
    constexpr wchar_t descriptorText[] =
        L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptorText, SDDL_REVISION_1, &descriptor, nullptr) == FALSE) {
        error = GetLastError();
        return false;
    }
    const BOOL applied = SetFileSecurityW(
        path.c_str(),
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor);
    error = applied != FALSE ? ERROR_SUCCESS : GetLastError();
    (void)LocalFree(descriptor);
    return applied != FALSE;
}

OperationResult RegisterAppCertDll(const std::wstring& path) noexcept {
    HKEY key = nullptr;
    const LSTATUS openStatus = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        kAppCertRegistryPath,
        0U,
        nullptr,
        REG_OPTION_NON_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
        nullptr,
        &key,
        nullptr);
    if (openStatus != ERROR_SUCCESS) {
        return Result(false, ErrorText(L"opening AppCertDlls registry key", openStatus));
    }

    if (path.size() >= std::numeric_limits<DWORD>::max() / sizeof(wchar_t)) {
        (void)RegCloseKey(key);
        return Result(false, L"installed DLL path is too long for REG_SZ");
    }
    const DWORD byteCount = static_cast<DWORD>((path.size() + 1U) * sizeof(wchar_t));
    const LSTATUS writeStatus = RegSetValueExW(
        key,
        kAppCertValueName,
        0U,
        REG_SZ,
        reinterpret_cast<const BYTE*>(path.c_str()),
        byteCount);
    (void)RegCloseKey(key);
    if (writeStatus != ERROR_SUCCESS) {
        return Result(false, ErrorText(L"writing AppCertDlls registry value", writeStatus));
    }
    return Result(true, L"AppCert DLL registered");
}

std::optional<std::wstring> RegisteredPath(DWORD& error) noexcept {
    HKEY key = nullptr;
    const LSTATUS openStatus = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        kAppCertRegistryPath,
        0U,
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        &key);
    if (openStatus != ERROR_SUCCESS) {
        error = static_cast<DWORD>(openStatus);
        return std::nullopt;
    }

    std::array<wchar_t, 32768> buffer{};
    DWORD type = 0;
    DWORD bytes = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
    const LSTATUS queryStatus = RegQueryValueExW(
        key,
        kAppCertValueName,
        nullptr,
        &type,
        reinterpret_cast<BYTE*>(buffer.data()),
        &bytes);
    (void)RegCloseKey(key);
    if (queryStatus != ERROR_SUCCESS || type != REG_SZ || bytes < sizeof(wchar_t)) {
        error = queryStatus == ERROR_SUCCESS ? ERROR_INVALID_DATATYPE
                                             : static_cast<DWORD>(queryStatus);
        return std::nullopt;
    }
    buffer.back() = L'\0';
    error = ERROR_SUCCESS;
    return std::wstring(buffer.data());
}

}  // namespace

std::wstring DefaultSiblingDllPath() noexcept {
    try {
        std::array<wchar_t, 32768> executable{};
        const DWORD length = GetModuleFileNameW(
            nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (length == 0U || length >= executable.size()) {
            return {};
        }
        return (std::filesystem::path(std::wstring(executable.data(), length)).parent_path() /
                kDllFileName)
            .wstring();
    } catch (...) {
        return {};
    }
}

OperationResult Install(const std::wstring& sourceDll) noexcept {
    try {
        const auto sourceVerification = VerifyAppCertDll(sourceDll);
        if (!sourceVerification.valid) {
            return Result(false, L"source validation failed: " + sourceVerification.detail);
        }

        const auto directory = InstallDirectory();
        const auto destination = InstalledDllPath();
        if (!directory.has_value() || !destination.has_value()) {
            return Result(false, L"cannot resolve the machine Program Files directory");
        }

        if (CreateDirectoryW(directory->c_str(), nullptr) == FALSE &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            return Result(false, ErrorText(L"creating install directory", GetLastError()));
        }

        DWORD aclError = ERROR_SUCCESS;
        if (!ApplyRestrictedAcl(directory.value(), aclError)) {
            return Result(false, ErrorText(L"securing install directory", aclError));
        }

        const bool destinationExisted =
            GetFileAttributesW(destination->c_str()) != INVALID_FILE_ATTRIBUTES;
        if (CopyFileW(sourceDll.c_str(), destination->c_str(), FALSE) == FALSE) {
            return Result(false, ErrorText(L"copying AppCert DLL", GetLastError()));
        }
        if (!ApplyRestrictedAcl(destination.value(), aclError)) {
            if (!destinationExisted) {
                (void)DeleteFileW(destination->c_str());
            }
            return Result(false, ErrorText(L"securing installed DLL", aclError));
        }

        const auto installedVerification = VerifyAppCertDll(destination.value());
        if (!installedVerification.valid) {
            if (!destinationExisted) {
                (void)DeleteFileW(destination->c_str());
            }
            return Result(false, L"installed DLL validation failed: " + installedVerification.detail);
        }

        const auto registration = RegisterAppCertDll(destination.value());
        if (!registration.succeeded) {
            if (!destinationExisted) {
                (void)DeleteFileW(destination->c_str());
            }
            return registration;
        }
        return Result(
            true,
            L"installed and registered " + destination.value() +
                L". Restart the game launcher; a reboot may be needed for an already-running parent.");
    } catch (...) {
        return Result(false, L"unexpected installer error");
    }
}

OperationResult Uninstall() noexcept {
    try {
        HKEY key = nullptr;
        const LSTATUS openStatus = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            kAppCertRegistryPath,
            0U,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &key);
        if (openStatus == ERROR_SUCCESS) {
            const LSTATUS deleteStatus = RegDeleteValueW(key, kAppCertValueName);
            (void)RegCloseKey(key);
            if (deleteStatus != ERROR_SUCCESS && deleteStatus != ERROR_FILE_NOT_FOUND) {
                return Result(false, ErrorText(L"deleting AppCertDlls registry value", deleteStatus));
            }
        } else if (openStatus != ERROR_FILE_NOT_FOUND) {
            return Result(false, ErrorText(L"opening AppCertDlls registry key", openStatus));
        }

        const auto destination = InstalledDllPath();
        const auto directory = InstallDirectory();
        if (!destination.has_value() || !directory.has_value()) {
            return Result(false, L"cannot resolve the machine Program Files directory");
        }

        bool rebootRequired = false;
        if (DeleteFileW(destination->c_str()) == FALSE) {
            const DWORD deleteError = GetLastError();
            if (deleteError != ERROR_FILE_NOT_FOUND) {
                if (MoveFileExW(
                        destination->c_str(), nullptr,
                        MOVEFILE_DELAY_UNTIL_REBOOT) == FALSE) {
                    return Result(false, ErrorText(L"removing installed DLL", deleteError));
                }
                rebootRequired = true;
            }
        }
        if (!rebootRequired) {
            (void)RemoveDirectoryW(directory->c_str());
        }
        return Result(
            true,
            rebootRequired
                ? L"registration removed; the in-use DLL is scheduled for deletion at reboot"
                : L"registration and installed DLL removed",
            rebootRequired);
    } catch (...) {
        return Result(false, L"unexpected uninstaller error");
    }
}

OperationResult Status() noexcept {
    try {
        DWORD error = ERROR_SUCCESS;
        const auto registered = RegisteredPath(error);
        if (!registered.has_value()) {
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
                return Result(true, L"not installed");
            }
            return Result(false, ErrorText(L"querying registration", error));
        }
        const auto verification = VerifyAppCertDll(registered.value());
        if (!verification.valid) {
            return Result(false, L"registered at " + registered.value() + L", but " + verification.detail);
        }
        return Result(true, L"installed and registered at " + registered.value());
    } catch (...) {
        return Result(false, L"unexpected status error");
    }
}

}  // namespace rsl::installer
