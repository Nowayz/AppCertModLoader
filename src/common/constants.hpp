#pragma once

#include <string_view>

namespace rsl {

inline constexpr std::wstring_view kTargetExecutable = L"Marvel-Win64-Shipping.exe";

// The installed launcher chain is:
// MarvelRivals_Launcher.exe -> Marvel.exe -> Marvel-Win64-Shipping.exe.
// Only the immediate parent of the Shipping executable needs the hook.
inline constexpr std::wstring_view kTargetParentExecutable = L"Marvel.exe";

inline constexpr wchar_t kProductName[] = L"RivalsSkinLoader";
inline constexpr wchar_t kDllFileName[] = L"RivalsSkinLoader.dll";
inline constexpr wchar_t kAppCertValueName[] = L"RivalsSkinLoader";
inline constexpr wchar_t kAppCertRegistryPath[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls";

}  // namespace rsl
