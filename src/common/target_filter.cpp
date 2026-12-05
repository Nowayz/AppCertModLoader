#include "common/target_filter.hpp"

#include "common/constants.hpp"

#include <Windows.h>

#include <cwchar>

namespace rsl {

std::wstring_view BaseName(const std::wstring_view path) noexcept {
    const auto separator = path.find_last_of(L"\\/");
    return separator == std::wstring_view::npos ? path : path.substr(separator + 1U);
}

std::wstring_view CommandLineImage(const std::wstring_view commandLine) noexcept {
    const auto first = commandLine.find_first_not_of(L" \t\r\n");
    if (first == std::wstring_view::npos) {
        return {};
    }

    if (commandLine[first] == L'\"') {
        const auto closing = commandLine.find(L'\"', first + 1U);
        if (closing == std::wstring_view::npos) {
            return {};
        }
        return commandLine.substr(first + 1U, closing - first - 1U);
    }

    const auto last = commandLine.find_first_of(L" \t\r\n", first);
    return commandLine.substr(
        first,
        last == std::wstring_view::npos ? std::wstring_view::npos : last - first);
}

bool EqualsOrdinalIgnoreCase(
    const std::wstring_view left,
    const std::wstring_view right) noexcept {
    if (left.size() != right.size() || left.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    if (left.empty()) {
        return true;
    }
    return CompareStringOrdinal(
               left.data(), static_cast<int>(left.size()),
               right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

bool IsTargetApplication(
    const wchar_t* applicationName,
    const wchar_t* commandLine) noexcept {
    std::wstring_view image;
    if (applicationName != nullptr && applicationName[0] != L'\0') {
        image = applicationName;
    } else if (commandLine != nullptr) {
        image = CommandLineImage(commandLine);
    }
    return EqualsOrdinalIgnoreCase(BaseName(image), kTargetExecutable);
}

bool IsTargetParentImage(const std::wstring_view imagePath) noexcept {
    const auto name = BaseName(imagePath);
#if defined(RSL_DEBUG_APPCERT_TESTING)
    // This uniquely named parent exists only so a Debug DLL can exercise the
    // real AppCert path without weakening the production parent-child pair.
    if (EqualsOrdinalIgnoreCase(name, L"RslAppCertTestParent.exe")) {
        return true;
    }
#endif
    return EqualsOrdinalIgnoreCase(name, kTargetParentExecutable);
}

bool IsTargetLaunch(
    const std::wstring_view parentImagePath,
    const wchar_t* applicationName,
    const wchar_t* commandLine) noexcept {
    return IsTargetParentImage(parentImagePath) &&
           IsTargetApplication(applicationName, commandLine);
}

bool IsTargetLaunch(
    const std::wstring_view parentImagePath,
    const std::wstring_view childImagePath) noexcept {
    return IsTargetParentImage(parentImagePath) &&
           EqualsOrdinalIgnoreCase(BaseName(childImagePath), kTargetExecutable);
}

}  // namespace rsl
