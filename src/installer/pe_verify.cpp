#include "installer/pe_verify.hpp"

#include <Windows.h>
#include <winnt.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace rsl::installer {
namespace {

class FileHandle final {
public:
    explicit FileHandle(const HANDLE value = INVALID_HANDLE_VALUE) noexcept : value_(value) {}
    ~FileHandle() {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) {
            (void)CloseHandle(value_);
        }
    }
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    [[nodiscard]] bool valid() const noexcept {
        return value_ != nullptr && value_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE value_;
};

class MappedView final {
public:
    explicit MappedView(void* value = nullptr) noexcept : value_(value) {}
    ~MappedView() {
        if (value_ != nullptr) {
            (void)UnmapViewOfFile(value_);
        }
    }
    MappedView(const MappedView&) = delete;
    MappedView& operator=(const MappedView&) = delete;
    [[nodiscard]] const std::uint8_t* bytes() const noexcept {
        return static_cast<const std::uint8_t*>(value_);
    }
    [[nodiscard]] bool valid() const noexcept { return value_ != nullptr; }

private:
    void* value_;
};

bool Fits(const std::size_t offset, const std::size_t length, const std::size_t size) noexcept {
    return offset <= size && length <= size - offset;
}

template <typename T>
bool ReadAt(
    const std::span<const std::uint8_t> file,
    const std::size_t offset,
    T& value) noexcept {
    if (!Fits(offset, sizeof(T), file.size())) {
        return false;
    }
    std::memcpy(&value, file.data() + offset, sizeof(T));
    return true;
}

std::optional<std::size_t> RvaToFileOffset(
    const DWORD rva,
    const std::span<const IMAGE_SECTION_HEADER> sections,
    const std::size_t fileSize,
    const DWORD sizeOfHeaders) noexcept {
    if (rva < sizeOfHeaders && rva < fileSize) {
        return static_cast<std::size_t>(rva);
    }
    for (const auto& section : sections) {
        const DWORD extent = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
        if (rva < section.VirtualAddress ||
            static_cast<std::uint64_t>(rva) >=
                static_cast<std::uint64_t>(section.VirtualAddress) + extent) {
            continue;
        }
        const auto delta = static_cast<std::uint64_t>(rva - section.VirtualAddress);
        const auto offset = static_cast<std::uint64_t>(section.PointerToRawData) + delta;
        if (offset >= fileSize || offset > std::numeric_limits<std::size_t>::max()) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(offset);
    }
    return std::nullopt;
}

bool NullTerminatedEquals(
    const std::span<const std::uint8_t> file,
    const std::size_t offset,
    const std::string_view expected) noexcept {
    if (!Fits(offset, expected.size() + 1U, file.size())) {
        return false;
    }
    return std::memcmp(file.data() + offset, expected.data(), expected.size()) == 0 &&
           file[offset + expected.size()] == 0U;
}

PeVerification Invalid(std::wstring detail) {
    return PeVerification{false, std::move(detail)};
}

}  // namespace

PeVerification VerifyAppCertDll(const std::wstring& path) noexcept {
    try {
        const FileHandle file(CreateFileW(
            path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file.valid()) {
            return Invalid(L"cannot open DLL (error " + std::to_wstring(GetLastError()) + L")");
        }

        LARGE_INTEGER length{};
        if (GetFileSizeEx(file.get(), &length) == FALSE || length.QuadPart <= 0 ||
            static_cast<unsigned long long>(length.QuadPart) >
                std::numeric_limits<std::size_t>::max()) {
            return Invalid(L"invalid DLL file length");
        }
        const auto fileSize = static_cast<std::size_t>(length.QuadPart);

        const FileHandle mapping(CreateFileMappingW(
            file.get(), nullptr, PAGE_READONLY, 0U, 0U, nullptr));
        if (!mapping.valid()) {
            return Invalid(L"cannot map DLL (error " + std::to_wstring(GetLastError()) + L")");
        }
        const MappedView view(MapViewOfFile(mapping.get(), FILE_MAP_READ, 0U, 0U, 0U));
        if (!view.valid()) {
            return Invalid(L"cannot read mapped DLL (error " + std::to_wstring(GetLastError()) + L")");
        }
        const std::span<const std::uint8_t> bytes(view.bytes(), fileSize);

        IMAGE_DOS_HEADER dos{};
        if (!ReadAt(bytes, 0U, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew < 0) {
            return Invalid(L"file is not a valid PE image");
        }
        const auto ntOffset = static_cast<std::size_t>(dos.e_lfanew);
        IMAGE_NT_HEADERS64 nt{};
        if (!ReadAt(bytes, ntOffset, nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
            nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            (nt.FileHeader.Characteristics & IMAGE_FILE_DLL) == 0U) {
            return Invalid(L"DLL must be a valid x64 PE DLL");
        }
        if (nt.FileHeader.NumberOfSections == 0U ||
            nt.FileHeader.NumberOfSections > 96U) {
            return Invalid(L"DLL has an invalid section table");
        }

        const auto sectionOffset = ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                                   nt.FileHeader.SizeOfOptionalHeader;
        const auto sectionBytes = static_cast<std::size_t>(nt.FileHeader.NumberOfSections) *
                                  sizeof(IMAGE_SECTION_HEADER);
        if (!Fits(sectionOffset, sectionBytes, bytes.size())) {
            return Invalid(L"DLL section table is truncated");
        }
        const auto* sectionPointer = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
            bytes.data() + sectionOffset);
        const std::span<const IMAGE_SECTION_HEADER> sections(
            sectionPointer, nt.FileHeader.NumberOfSections);

        const auto& exportEntry =
            nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (exportEntry.VirtualAddress == 0U || exportEntry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
            return Invalid(L"DLL has no export directory");
        }
        const auto exportOffset = RvaToFileOffset(
            exportEntry.VirtualAddress, sections, fileSize, nt.OptionalHeader.SizeOfHeaders);
        IMAGE_EXPORT_DIRECTORY exports{};
        if (!exportOffset.has_value() ||
            !ReadAt(bytes, exportOffset.value(), exports) ||
            exports.NumberOfNames == 0U || exports.NumberOfNames > 65536U) {
            return Invalid(L"DLL export directory is invalid");
        }

        const auto namesOffset = RvaToFileOffset(
            exports.AddressOfNames, sections, fileSize, nt.OptionalHeader.SizeOfHeaders);
        const auto ordinalsOffset = RvaToFileOffset(
            exports.AddressOfNameOrdinals, sections, fileSize, nt.OptionalHeader.SizeOfHeaders);
        const auto functionsOffset = RvaToFileOffset(
            exports.AddressOfFunctions, sections, fileSize, nt.OptionalHeader.SizeOfHeaders);
        const auto nameTableSize = static_cast<std::size_t>(exports.NumberOfNames) * sizeof(DWORD);
        const auto ordinalTableSize =
            static_cast<std::size_t>(exports.NumberOfNames) * sizeof(WORD);
        const auto functionTableSize =
            static_cast<std::size_t>(exports.NumberOfFunctions) * sizeof(DWORD);
        if (!namesOffset.has_value() || !ordinalsOffset.has_value() ||
            !functionsOffset.has_value() ||
            !Fits(namesOffset.value(), nameTableSize, fileSize) ||
            !Fits(ordinalsOffset.value(), ordinalTableSize, fileSize) ||
            !Fits(functionsOffset.value(), functionTableSize, fileSize)) {
            return Invalid(L"DLL export tables are truncated");
        }

        for (DWORD index = 0; index < exports.NumberOfNames; ++index) {
            DWORD nameRva = 0;
            WORD ordinal = 0;
            std::memcpy(
                &nameRva,
                bytes.data() + namesOffset.value() +
                    static_cast<std::size_t>(index) * sizeof(DWORD),
                sizeof(nameRva));
            std::memcpy(
                &ordinal,
                bytes.data() + ordinalsOffset.value() +
                    static_cast<std::size_t>(index) * sizeof(WORD),
                sizeof(ordinal));
            const auto nameOffset = RvaToFileOffset(
                nameRva, sections, fileSize, nt.OptionalHeader.SizeOfHeaders);
            if (!nameOffset.has_value() ||
                !NullTerminatedEquals(bytes, nameOffset.value(), "CreateProcessNotify")) {
                continue;
            }
            if (ordinal >= exports.NumberOfFunctions) {
                return Invalid(L"CreateProcessNotify has an invalid export ordinal");
            }
            DWORD functionRva = 0;
            std::memcpy(
                &functionRva,
                bytes.data() + functionsOffset.value() +
                    static_cast<std::size_t>(ordinal) * sizeof(DWORD),
                sizeof(functionRva));
            if (functionRva == 0U ||
                (functionRva >= exportEntry.VirtualAddress &&
                 functionRva < exportEntry.VirtualAddress + exportEntry.Size)) {
                return Invalid(L"CreateProcessNotify must be a concrete function export");
            }
            return PeVerification{true, L"valid x64 AppCert DLL"};
        }
        return Invalid(L"DLL does not export CreateProcessNotify");
    } catch (...) {
        return Invalid(L"unexpected error while validating DLL");
    }
}

}  // namespace rsl::installer
