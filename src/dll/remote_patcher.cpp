#include "dll/remote_patcher.hpp"

#include "common/native_api.hpp"
#include "common/patch_builder.hpp"
#include "common/pattern.hpp"
#include "common/startup_marker.hpp"

#include <Windows.h>
#include <winnt.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace rsl {
namespace {

constexpr std::array<std::uint8_t, 17> kSigningCallPattern = {
    0xE8, 0, 0, 0, 0,
    0x48, 0x8B, 0xF8, 0x39, 0x70, 0,
    0x0F, 0x84, 0, 0, 0, 0,
};
constexpr std::array<std::uint8_t, 17> kSigningCallMask = {
    1, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 0,
    1, 1, 0, 0, 0, 0,
};
constexpr std::size_t kScanChunkSize = 1024U * 1024U;
constexpr std::size_t kGetterProbeSize = 128U;
constexpr std::size_t kMaximumSections = 96U;
constexpr std::uint32_t kMaximumImageSize = 1024U * 1024U * 1024U;
constexpr std::size_t kMaximumRuntimeFunctionSize = 1024U * 1024U;
constexpr std::uintptr_t kPebImageBaseOffsetX64 = 0x10U;
constexpr NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103L);
constexpr LONGLONG kMonitorPollInterval100ns = -100000LL;  // 10 ms, relative.

struct NativeProcessBasicInformation {
    NTSTATUS exitStatus;
    PVOID pebBaseAddress;
    ULONG_PTR affinityMask;
    LONG basePriority;
    ULONG_PTR processId;
    ULONG_PTR inheritedProcessId;
};

struct RemoteSection {
    std::uintptr_t base = 0U;
    std::size_t size = 0U;
    DWORD characteristics = 0U;
};

struct RemoteImage {
    std::uintptr_t base = 0;
    std::uint32_t size = 0;
    std::uintptr_t textBase = 0;
    std::size_t textSize = 0;
    ULONG_PTR processId = 0U;
    std::uintptr_t exceptionTable = 0U;
    std::size_t exceptionTableSize = 0U;
    std::vector<RemoteSection> sections;
};

struct RuntimeFunctionRange {
    std::uintptr_t base = 0U;
    std::size_t size = 0U;
};

struct TextScanResult {
    std::vector<std::uintptr_t> signingCallSites;
    std::vector<std::uintptr_t> startupNameReferences;
};

struct RestorationMonitorContext {
    HANDLE process = nullptr;  // Borrowed from the launcher's handle table.
    PatchRestorationState restoration{};
};

enum class RestoreError {
    none,
    process_changed,
    memory_query_failed,
    patch_changed,
    protection_change_failed,
    memory_write_failed,
    memory_verify_failed,
    protection_restore_failed,
    instruction_cache_flush_failed,
};

struct RestoreResult {
    bool restored = false;
    RestoreError error = RestoreError::none;
    DWORD systemError = ERROR_SUCCESS;
};

PatchResult Failure(
    const PatchError error,
    const DWORD systemError = ERROR_GEN_FAILURE) noexcept {
    PatchResult result;
    result.error = error;
    result.systemError = systemError;
    return result;
}

bool RangeFits(
    const std::uintptr_t base,
    const std::size_t size,
    const std::uintptr_t outerBase,
    const std::size_t outerSize) noexcept {
    if (base < outerBase || size > std::numeric_limits<std::uintptr_t>::max() - base ||
        outerSize > std::numeric_limits<std::uintptr_t>::max() - outerBase) {
        return false;
    }
    return base + size <= outerBase + outerSize;
}

std::optional<std::uintptr_t> CheckedAdd(
    const std::uintptr_t base,
    const std::uintptr_t offset) noexcept {
    if (offset > std::numeric_limits<std::uintptr_t>::max() - base) {
        return std::nullopt;
    }
    return base + offset;
}

bool ReadExact(
    const NativeApi& api,
    const HANDLE process,
    const std::uintptr_t address,
    const std::span<std::uint8_t> destination,
    DWORD& error) noexcept {
    SIZE_T bytesRead = 0;
    const NTSTATUS status = api.readVirtualMemory(
        process,
        reinterpret_cast<PVOID>(address),
        destination.data(),
        destination.size(),
        &bytesRead);
    if (!NtSuccess(status) || bytesRead != destination.size()) {
        error = NtSuccess(status) ? ERROR_PARTIAL_COPY : api.ToWin32Error(status);
        return false;
    }
    return true;
}

template <typename T>
bool ReadObject(
    const NativeApi& api,
    const HANDLE process,
    const std::uintptr_t address,
    T& destination,
    DWORD& error) noexcept {
    auto bytes = std::span<std::uint8_t>(
        reinterpret_cast<std::uint8_t*>(&destination), sizeof(destination));
    return ReadExact(api, process, address, bytes, error);
}

bool WriteExact(
    const NativeApi& api,
    const HANDLE process,
    const std::uintptr_t address,
    const std::span<const std::uint8_t> source,
    DWORD& error) noexcept {
    SIZE_T bytesWritten = 0U;
    const NTSTATUS status = api.writeVirtualMemory(
        process,
        reinterpret_cast<PVOID>(address),
        source.data(),
        source.size(),
        &bytesWritten);
    if (!NtSuccess(status) || bytesWritten != source.size()) {
        error = NtSuccess(status) ? ERROR_PARTIAL_COPY : api.ToWin32Error(status);
        return false;
    }
    return true;
}

template <typename Function>
PVOID FunctionAddress(const Function function) noexcept {
    static_assert(sizeof(Function) == sizeof(PVOID));
    PVOID address = nullptr;
    std::memcpy(&address, &function, sizeof(address));
    return address;
}

bool QueryMemory(
    const NativeApi& api,
    const HANDLE process,
    const std::uintptr_t address,
    MEMORY_BASIC_INFORMATION& information,
    DWORD& error) noexcept {
    SIZE_T returned = 0;
    const NTSTATUS status = api.queryVirtualMemory(
        process,
        reinterpret_cast<PVOID>(address),
        0U,  // MemoryBasicInformation
        &information,
        sizeof(information),
        &returned);
    if (!NtSuccess(status) || returned < sizeof(information)) {
        error = NtSuccess(status) ? ERROR_PARTIAL_COPY : api.ToWin32Error(status);
        return false;
    }
    return true;
}

bool IsExecutableProtection(const DWORD protection) noexcept {
    switch (protection & 0xFFU) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

bool IsWritableProtection(const DWORD protection) noexcept {
    switch (protection & 0xFFU) {
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

bool IsUsableRegion(const MEMORY_BASIC_INFORMATION& information) noexcept {
    return information.State == MEM_COMMIT &&
           (information.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0U;
}

bool IsReadOnlyImageDataSection(const RemoteSection& section) noexcept {
    return (section.characteristics & IMAGE_SCN_MEM_READ) != 0U &&
           (section.characteristics &
            (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) == 0U;
}

bool IsWritableImageDataSection(const RemoteSection& section) noexcept {
    return (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0U &&
           (section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0U;
}

const RemoteSection* FindContainingSection(
    const RemoteImage& image,
    const std::uintptr_t address,
    const std::size_t size) noexcept {
    for (const auto& section : image.sections) {
        if (RangeFits(address, size, section.base, section.size)) {
            return &section;
        }
    }
    return nullptr;
}

std::optional<RemoteImage> ReadRemoteImage(
    const NativeApi& api,
    const HANDLE process,
    DWORD& error) {
    NativeProcessBasicInformation basic{};
    ULONG returned = 0;
    const NTSTATUS queryStatus = api.queryInformationProcess(
        process,
        ProcessBasicInformation,
        &basic,
        static_cast<ULONG>(sizeof(basic)),
        &returned);
    if (!NtSuccess(queryStatus) || basic.pebBaseAddress == nullptr) {
        error = api.ToWin32Error(queryStatus);
        return std::nullopt;
    }

    const auto peb = reinterpret_cast<std::uintptr_t>(basic.pebBaseAddress);
    if (peb > std::numeric_limits<std::uintptr_t>::max() - kPebImageBaseOffsetX64) {
        error = ERROR_ARITHMETIC_OVERFLOW;
        return std::nullopt;
    }
    PVOID imageBasePointer = nullptr;
    if (!ReadObject(
            api, process, peb + kPebImageBaseOffsetX64,
            imageBasePointer, error) || imageBasePointer == nullptr) {
        return std::nullopt;
    }
    const auto imageBase = reinterpret_cast<std::uintptr_t>(imageBasePointer);

    IMAGE_DOS_HEADER dos{};
    if (!ReadObject(api, process, imageBase, dos, error) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        dos.e_lfanew > 1024 * 1024) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }
    const auto ntAddressValue = CheckedAdd(
        imageBase, static_cast<std::uintptr_t>(dos.e_lfanew));
    if (!ntAddressValue.has_value()) {
        error = ERROR_ARITHMETIC_OVERFLOW;
        return std::nullopt;
    }
    const auto ntAddress = ntAddressValue.value();
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadObject(api, process, ntAddress, nt, error) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.SizeOfImage == 0U ||
        nt.OptionalHeader.SizeOfImage > kMaximumImageSize ||
        nt.FileHeader.NumberOfSections == 0U ||
        nt.FileHeader.NumberOfSections > kMaximumSections) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }

    const auto sectionTableValue = CheckedAdd(
        ntAddress,
        sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
            static_cast<std::uintptr_t>(nt.FileHeader.SizeOfOptionalHeader));
    if (!sectionTableValue.has_value()) {
        error = ERROR_ARITHMETIC_OVERFLOW;
        return std::nullopt;
    }
    const auto sectionTable = sectionTableValue.value();
    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    auto sectionBytes = std::span<std::uint8_t>(
        reinterpret_cast<std::uint8_t*>(sections.data()),
        sections.size() * sizeof(IMAGE_SECTION_HEADER));
    if (!ReadExact(api, process, sectionTable, sectionBytes, error)) {
        return std::nullopt;
    }

    RemoteImage image{};
    image.base = imageBase;
    image.size = nt.OptionalHeader.SizeOfImage;
    image.processId = basic.processId;
    image.sections.reserve(sections.size());

    for (const auto& section : sections) {
        const auto virtualSize = static_cast<std::size_t>(
            section.Misc.VirtualSize != 0U
                ? section.Misc.VirtualSize
                : section.SizeOfRawData);
        if (virtualSize == 0U) {
            continue;
        }
        const auto sectionBase = CheckedAdd(imageBase, section.VirtualAddress);
        if (!sectionBase.has_value() ||
            !RangeFits(
                sectionBase.value(),
                virtualSize,
                imageBase,
                nt.OptionalHeader.SizeOfImage)) {
            error = ERROR_BAD_EXE_FORMAT;
            return std::nullopt;
        }
        image.sections.push_back(RemoteSection{
            sectionBase.value(),
            virtualSize,
            section.Characteristics,
        });

        constexpr std::array<std::uint8_t, 5> textName = {
            '.', 't', 'e', 'x', 't',
        };
        if (std::equal(textName.begin(), textName.end(), section.Name) &&
            (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0U) {
            if (image.textBase != 0U) {
                error = ERROR_DUP_NAME;
                return std::nullopt;
            }
            image.textBase = sectionBase.value();
            image.textSize = virtualSize;
        }
    }

    if (image.textBase == 0U || image.textSize == 0U) {
        error = ERROR_NOT_FOUND;
        return std::nullopt;
    }

    const auto& exceptionDirectory =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto exceptionTable = CheckedAdd(
        imageBase, exceptionDirectory.VirtualAddress);
    if (exceptionDirectory.VirtualAddress == 0U ||
        exceptionDirectory.Size < sizeof(RUNTIME_FUNCTION) ||
        !exceptionTable.has_value() ||
        !RangeFits(
            exceptionTable.value(),
            exceptionDirectory.Size,
            imageBase,
            nt.OptionalHeader.SizeOfImage)) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }
    image.exceptionTable = exceptionTable.value();
    image.exceptionTableSize = exceptionDirectory.Size;
    return image;
}

bool ScanSectionForPattern(
    const NativeApi& api,
    const HANDLE process,
    const RemoteSection& section,
    const PatternView pattern,
    std::vector<std::uintptr_t>& matches,
    const std::size_t maximumMatches,
    DWORD& error) {
    const auto sectionEnd = section.base + section.size;
    std::uintptr_t cursor = section.base;
    std::vector<std::uint8_t> carry;
    carry.reserve(pattern.bytes.size() - 1U);

    while (cursor < sectionEnd && matches.size() < maximumMatches) {
        MEMORY_BASIC_INFORMATION information{};
        if (!QueryMemory(api, process, cursor, information, error)) {
            return false;
        }
        const auto regionBase = reinterpret_cast<std::uintptr_t>(information.BaseAddress);
        if (information.RegionSize == 0U ||
            regionBase > std::numeric_limits<std::uintptr_t>::max() - information.RegionSize) {
            error = ERROR_BAD_LENGTH;
            return false;
        }
        const auto regionEnd = regionBase + information.RegionSize;
        const auto readableEnd = (std::min)(sectionEnd, regionEnd);
        if (readableEnd <= cursor) {
            error = ERROR_BAD_LENGTH;
            return false;
        }
        if (!IsUsableRegion(information)) {
            error = ERROR_NOACCESS;
            return false;
        }

        while (cursor < readableEnd && matches.size() < maximumMatches) {
            const auto remaining = readableEnd - cursor;
            const auto request = static_cast<std::size_t>(
                (std::min)(remaining, static_cast<std::uintptr_t>(kScanChunkSize)));
            std::vector<std::uint8_t> window(carry.size() + request);
            std::copy(carry.begin(), carry.end(), window.begin());

            SIZE_T bytesRead = 0;
            const NTSTATUS readStatus = api.readVirtualMemory(
                process,
                reinterpret_cast<PVOID>(cursor),
                window.data() + carry.size(),
                request,
                &bytesRead);
            if (!NtSuccess(readStatus) || bytesRead != request) {
                error = NtSuccess(readStatus)
                            ? ERROR_PARTIAL_COPY
                            : api.ToWin32Error(readStatus);
                return false;
            }

            const auto windowBase = cursor - carry.size();
            for (const auto offset :
                 FindPatternMatches(window, pattern, maximumMatches)) {
                const auto address = windowBase + offset;
                if (matches.empty() || matches.back() != address) {
                    matches.push_back(address);
                    if (matches.size() >= maximumMatches) {
                        break;
                    }
                }
            }

            const auto carrySize = (std::min)(
                pattern.bytes.size() - 1U, window.size());
            carry.assign(window.end() - static_cast<std::ptrdiff_t>(carrySize), window.end());
            cursor += request;
        }
    }
    return true;
}

bool FindStartupFunctionName(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    std::vector<std::uintptr_t>& matches,
    DWORD& error) {
    constexpr std::string_view functionName(kPostStartupScreenFunctionName);
    const auto nameBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(functionName.data()),
        functionName.size() + 1U);
    std::vector<std::uint8_t> mask(nameBytes.size(), 1U);
    const PatternView pattern{nameBytes, mask};

    for (const auto& section : image.sections) {
        if (!IsReadOnlyImageDataSection(section)) {
            continue;
        }
        if (!ScanSectionForPattern(
                api, process, section, pattern, matches, 2U, error)) {
            return false;
        }
        if (matches.size() >= 2U) {
            break;
        }
    }
    return true;
}

bool ScanExecutableSection(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const std::uintptr_t startupFunctionName,
    TextScanResult& result,
    DWORD& error) {
    const PatternView signingPattern{kSigningCallPattern, kSigningCallMask};
    constexpr std::size_t ripLeaCarryBytes = 6U;
    const std::size_t carryCapacity = (std::max)(
        signingPattern.bytes.size() - 1U, ripLeaCarryBytes);
    const auto textEnd = image.textBase + image.textSize;
    std::uintptr_t cursor = image.textBase;
    std::vector<std::uint8_t> carry;
    carry.reserve(carryCapacity);

    while (cursor < textEnd &&
           result.signingCallSites.size() < 2U &&
           result.startupNameReferences.size() < 2U) {
        MEMORY_BASIC_INFORMATION information{};
        if (!QueryMemory(api, process, cursor, information, error)) {
            return false;
        }
        const auto regionBase =
            reinterpret_cast<std::uintptr_t>(information.BaseAddress);
        if (information.RegionSize == 0U ||
            regionBase >
                std::numeric_limits<std::uintptr_t>::max() -
                    information.RegionSize) {
            error = ERROR_BAD_LENGTH;
            return false;
        }
        const auto regionEnd = regionBase + information.RegionSize;
        const auto readableEnd = (std::min)(textEnd, regionEnd);
        if (readableEnd <= cursor) {
            error = ERROR_BAD_LENGTH;
            return false;
        }
        if (!IsUsableRegion(information) ||
            !IsExecutableProtection(information.Protect)) {
            error = ERROR_NOACCESS;
            return false;
        }

        while (cursor < readableEnd &&
               result.signingCallSites.size() < 2U &&
               result.startupNameReferences.size() < 2U) {
            const auto remaining = readableEnd - cursor;
            const auto request = static_cast<std::size_t>((std::min)(
                remaining,
                static_cast<std::uintptr_t>(kScanChunkSize)));
            std::vector<std::uint8_t> window(carry.size() + request);
            std::copy(carry.begin(), carry.end(), window.begin());

            SIZE_T bytesRead = 0U;
            const NTSTATUS readStatus = api.readVirtualMemory(
                process,
                reinterpret_cast<PVOID>(cursor),
                window.data() + carry.size(),
                request,
                &bytesRead);
            if (!NtSuccess(readStatus) || bytesRead != request) {
                error = NtSuccess(readStatus)
                            ? ERROR_PARTIAL_COPY
                            : api.ToWin32Error(readStatus);
                return false;
            }

            const auto windowBase = cursor - carry.size();
            for (const auto offset :
                 FindPatternMatches(window, signingPattern, 2U)) {
                const auto address = windowBase + offset;
                if (result.signingCallSites.empty() ||
                    result.signingCallSites.back() != address) {
                    result.signingCallSites.push_back(address);
                    if (result.signingCallSites.size() >= 2U) {
                        break;
                    }
                }
            }
            for (const auto offset : FindRipRelativeLeaReferences(
                     window, windowBase, startupFunctionName, 2U)) {
                const auto address = windowBase + offset;
                if (result.startupNameReferences.empty() ||
                    result.startupNameReferences.back() != address) {
                    result.startupNameReferences.push_back(address);
                    if (result.startupNameReferences.size() >= 2U) {
                        break;
                    }
                }
            }

            const auto carrySize =
                (std::min)(carryCapacity, window.size());
            carry.assign(
                window.end() - static_cast<std::ptrdiff_t>(carrySize),
                window.end());
            cursor += request;
        }
    }
    return true;
}

bool ReadRuntimeFunctionEntry(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const std::size_t index,
    RUNTIME_FUNCTION& entry,
    DWORD& error) noexcept {
    const std::size_t entryCount =
        image.exceptionTableSize / sizeof(RUNTIME_FUNCTION);
    if (index >= entryCount) {
        error = ERROR_INVALID_INDEX;
        return false;
    }
    return ReadObject(
        api,
        process,
        image.exceptionTable + index * sizeof(entry),
        entry,
        error);
}

bool ReadChainedRuntimeFunction(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const RUNTIME_FUNCTION& entry,
    RUNTIME_FUNCTION& chained,
    bool& isChained,
    DWORD& error) noexcept {
    isChained = false;
    constexpr std::uint8_t unwindFlagChainInfo = 0x04U;
    const DWORD unwindRva = entry.UnwindData & ~0x03U;
    const auto unwindAddress = CheckedAdd(image.base, unwindRva);
    if (!unwindAddress.has_value() ||
        !RangeFits(unwindAddress.value(), 4U, image.base, image.size)) {
        error = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    std::array<std::uint8_t, 4> header{};
    if (!ReadExact(
            api, process, unwindAddress.value(), header, error)) {
        return false;
    }
    const std::uint8_t flags =
        static_cast<std::uint8_t>((header[0] >> 3U) & 0x1FU);
    if ((flags & unwindFlagChainInfo) == 0U) {
        return true;
    }

    const std::size_t unwindCodeCount = header[2];
    const std::size_t alignedCodeCount = (unwindCodeCount + 1U) & ~1U;
    const std::size_t chainOffset = 4U + alignedCodeCount * 2U;
    const auto chainAddress = CheckedAdd(
        unwindAddress.value(), chainOffset);
    if (!chainAddress.has_value() ||
        !RangeFits(
            chainAddress.value(), sizeof(chained), image.base, image.size) ||
        !ReadObject(
            api,
            process,
            chainAddress.value(),
            chained,
            error) ||
        chained.EndAddress <= chained.BeginAddress) {
        if (error == ERROR_SUCCESS) {
            error = ERROR_BAD_EXE_FORMAT;
        }
        return false;
    }
    isChained = true;
    return true;
}

bool ResolveRuntimeFunctionRoot(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    RUNTIME_FUNCTION entry,
    RUNTIME_FUNCTION& root,
    DWORD& error) noexcept {
    constexpr unsigned int maximumChainDepth = 32U;
    for (unsigned int depth = 0U; depth < maximumChainDepth; ++depth) {
        RUNTIME_FUNCTION chained{};
        bool isChained = false;
        if (!ReadChainedRuntimeFunction(
                api,
                process,
                image,
                entry,
                chained,
                isChained,
                error)) {
            return false;
        }
        if (!isChained) {
            root = entry;
            return true;
        }
        if (chained.BeginAddress == entry.BeginAddress &&
            chained.EndAddress == entry.EndAddress &&
            chained.UnwindData == entry.UnwindData) {
            error = ERROR_BAD_EXE_FORMAT;
            return false;
        }
        entry = chained;
    }
    error = ERROR_BAD_EXE_FORMAT;
    return false;
}

std::optional<std::size_t> FindRuntimeFunctionIndex(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const DWORD addressRva,
    RUNTIME_FUNCTION& entry,
    DWORD& error) noexcept {
    const std::size_t entryCount =
        image.exceptionTableSize / sizeof(RUNTIME_FUNCTION);
    std::size_t low = 0U;
    std::size_t high = entryCount;
    while (low < high) {
        const std::size_t middle = low + ((high - low) / 2U);
        if (!ReadRuntimeFunctionEntry(
                api, process, image, middle, entry, error)) {
            return std::nullopt;
        }
        if (addressRva < entry.BeginAddress) {
            high = middle;
        } else if (addressRva >= entry.EndAddress) {
            low = middle + 1U;
        } else {
            return middle;
        }
    }
    error = ERROR_NOT_FOUND;
    return std::nullopt;
}

std::optional<RuntimeFunctionRange> FindContainingRuntimeFunction(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const std::uintptr_t address,
    DWORD& error) noexcept {
    if (address < image.base ||
        address - image.base > std::numeric_limits<DWORD>::max()) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }

    RUNTIME_FUNCTION containing{};
    const auto containingIndex = FindRuntimeFunctionIndex(
        api,
        process,
        image,
        static_cast<DWORD>(address - image.base),
        containing,
        error);
    if (!containingIndex.has_value()) {
        return std::nullopt;
    }

    RUNTIME_FUNCTION root{};
    if (!ResolveRuntimeFunctionRoot(
            api, process, image, containing, root, error)) {
        return std::nullopt;
    }

    RUNTIME_FUNCTION rootFromTable{};
    const auto rootIndex = FindRuntimeFunctionIndex(
        api,
        process,
        image,
        root.BeginAddress,
        rootFromTable,
        error);
    if (!rootIndex.has_value() ||
        rootFromTable.BeginAddress != root.BeginAddress ||
        rootFromTable.EndAddress != root.EndAddress ||
        rootFromTable.UnwindData != root.UnwindData) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }

    DWORD logicalEnd = root.EndAddress;
    const std::size_t entryCount =
        image.exceptionTableSize / sizeof(RUNTIME_FUNCTION);
    for (std::size_t index = rootIndex.value() + 1U;
         index < entryCount;
         ++index) {
        RUNTIME_FUNCTION candidate{};
        if (!ReadRuntimeFunctionEntry(
                api, process, image, index, candidate, error)) {
            return std::nullopt;
        }
        if (candidate.BeginAddress != logicalEnd) {
            break;
        }

        RUNTIME_FUNCTION candidateRoot{};
        if (!ResolveRuntimeFunctionRoot(
                api, process, image, candidate, candidateRoot, error)) {
            return std::nullopt;
        }
        if (candidateRoot.BeginAddress != root.BeginAddress ||
            candidateRoot.EndAddress != root.EndAddress ||
            candidateRoot.UnwindData != root.UnwindData) {
            break;
        }
        logicalEnd = candidate.EndAddress;
        if (logicalEnd <= root.BeginAddress ||
            static_cast<std::size_t>(logicalEnd - root.BeginAddress) >
                kMaximumRuntimeFunctionSize) {
            error = ERROR_BAD_EXE_FORMAT;
            return std::nullopt;
        }
    }

    if (logicalEnd <= root.BeginAddress) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }
    const auto functionSize = static_cast<std::size_t>(
        logicalEnd - root.BeginAddress);
    const auto functionBase = CheckedAdd(image.base, root.BeginAddress);
    if (!functionBase.has_value() || functionSize == 0U ||
        functionSize > kMaximumRuntimeFunctionSize ||
        !RangeFits(
            functionBase.value(),
            functionSize,
            image.textBase,
            image.textSize)) {
        error = ERROR_BAD_EXE_FORMAT;
        return std::nullopt;
    }
    return RuntimeFunctionRange{functionBase.value(), functionSize};
}

std::optional<std::uintptr_t> FindStartupCompletionMarker(
    const NativeApi& api,
    const HANDLE process,
    const RemoteImage& image,
    const std::uintptr_t startupNameReference,
    PatchError& patchError,
    DWORD& error) {
    const auto function = FindContainingRuntimeFunction(
        api, process, image, startupNameReference, error);
    if (!function.has_value()) {
        patchError = PatchError::startup_function_not_found;
        return std::nullopt;
    }

    std::vector<std::uint8_t> functionCode(function->size);
    if (!ReadExact(
            api,
            process,
            function->base,
            functionCode,
            error)) {
        patchError = PatchError::memory_read_failed;
        return std::nullopt;
    }
    const auto stores = FindStartupMarkerStores(
        functionCode, function->base);
    if (stores.empty()) {
        patchError = PatchError::startup_marker_not_found;
        error = ERROR_NOT_FOUND;
        return std::nullopt;
    }

    std::vector<std::uintptr_t> validMarkers;
    for (const auto& store : stores) {
        if ((store.destination & (alignof(double) - 1U)) != 0U ||
            !RangeFits(store.destination, sizeof(double), image.base, image.size)) {
            continue;
        }
        const RemoteSection* const section = FindContainingSection(
            image, store.destination, sizeof(double));
        if (section == nullptr || !IsWritableImageDataSection(*section)) {
            continue;
        }

        MEMORY_BASIC_INFORMATION information{};
        DWORD queryError = ERROR_SUCCESS;
        if (!QueryMemory(
                api, process, store.destination, information, queryError) ||
            !IsUsableRegion(information) ||
            !IsWritableProtection(information.Protect) ||
            information.Type != MEM_IMAGE ||
            !RangeFits(
                store.destination,
                sizeof(double),
                reinterpret_cast<std::uintptr_t>(information.BaseAddress),
                information.RegionSize)) {
            continue;
        }

        std::uint64_t initialValue = 1U;
        DWORD readError = ERROR_SUCCESS;
        if (!ReadObject(
                api,
                process,
                store.destination,
                initialValue,
                readError) ||
            initialValue != 0U) {
            continue;
        }
        if (std::find(
                validMarkers.begin(),
                validMarkers.end(),
                store.destination) == validMarkers.end()) {
            validMarkers.push_back(store.destination);
        }
    }

    if (validMarkers.empty()) {
        patchError = PatchError::startup_marker_invalid;
        error = ERROR_INVALID_DATA;
        return std::nullopt;
    }
    if (validMarkers.size() != 1U) {
        patchError = PatchError::startup_marker_ambiguous;
        error = ERROR_DUP_NAME;
        return std::nullopt;
    }
    return validMarkers.front();
}

bool IsExpectedProcessRunning(
    const NativeApi& api,
    const HANDLE process,
    const PatchRestorationState& restoration,
    bool& exited,
    DWORD& error) noexcept {
    exited = false;
    NativeProcessBasicInformation basic{};
    ULONG returned = 0U;
    const NTSTATUS status = api.queryInformationProcess(
        process,
        ProcessBasicInformation,
        &basic,
        static_cast<ULONG>(sizeof(basic)),
        &returned);
    if (!NtSuccess(status)) {
        error = api.ToWin32Error(status);
        return false;
    }
    if (basic.processId != restoration.processId ||
        basic.pebBaseAddress == nullptr) {
        error = ERROR_INVALID_HANDLE;
        return false;
    }
    if (basic.exitStatus != kStatusPending) {
        exited = true;
        return false;
    }

    const auto peb = reinterpret_cast<std::uintptr_t>(basic.pebBaseAddress);
    if (peb >
        std::numeric_limits<std::uintptr_t>::max() - kPebImageBaseOffsetX64) {
        error = ERROR_ARITHMETIC_OVERFLOW;
        return false;
    }
    PVOID imageBase = nullptr;
    if (!ReadObject(
            api,
            process,
            peb + kPebImageBaseOffsetX64,
            imageBase,
            error) ||
        reinterpret_cast<std::uintptr_t>(imageBase) !=
            restoration.imageBase) {
        if (error == ERROR_SUCCESS) {
            error = ERROR_INVALID_HANDLE;
        }
        return false;
    }
    return true;
}

RestoreResult RestorePatchedMemory(
    const NativeApi& api,
    const HANDLE process,
    const PatchRestorationState& restoration) noexcept {
    bool exited = false;
    DWORD error = ERROR_SUCCESS;
    if (!IsExpectedProcessRunning(
            api, process, restoration, exited, error)) {
        return RestoreResult{
            false,
            RestoreError::process_changed,
            exited ? ERROR_PROCESS_ABORTED : error,
        };
    }

    std::array<std::uint8_t, kSigningGetterPatchSize> current{};
    if (!ReadExact(
            api, process, restoration.patchAddress, current, error)) {
        return RestoreResult{false, RestoreError::patch_changed, error};
    }
    if (current == restoration.originalBytes) {
        return RestoreResult{true, RestoreError::none, ERROR_SUCCESS};
    }
    if (current != restoration.patchedBytes) {
        return RestoreResult{
            false, RestoreError::patch_changed, ERROR_INVALID_DATA};
    }

    MEMORY_BASIC_INFORMATION information{};
    if (!QueryMemory(
            api,
            process,
            restoration.patchAddress,
            information,
            error) ||
        !IsUsableRegion(information) ||
        !IsExecutableProtection(information.Protect) ||
        !RangeFits(
            restoration.patchAddress,
            restoration.originalBytes.size(),
            reinterpret_cast<std::uintptr_t>(information.BaseAddress),
            information.RegionSize)) {
        if (error == ERROR_SUCCESS) {
            error = ERROR_NOACCESS;
        }
        return RestoreResult{
            false, RestoreError::memory_query_failed, error};
    }

    PVOID protectedBase =
        reinterpret_cast<PVOID>(restoration.patchAddress);
    SIZE_T protectedSize = restoration.originalBytes.size();
    ULONG protectionBeforeRestore = 0U;
    const NTSTATUS protectStatus = api.protectVirtualMemory(
        process,
        &protectedBase,
        &protectedSize,
        PAGE_EXECUTE_READWRITE,
        &protectionBeforeRestore);
    if (!NtSuccess(protectStatus)) {
        return RestoreResult{
            false,
            RestoreError::protection_change_failed,
            api.ToWin32Error(protectStatus),
        };
    }

    bool restored = WriteExact(
        api,
        process,
        restoration.patchAddress,
        restoration.originalBytes,
        error);
    std::array<std::uint8_t, kSigningGetterPatchSize> verification{};
    if (restored) {
        restored = ReadExact(
            api,
            process,
            restoration.patchAddress,
            verification,
            error);
        if (restored && verification != restoration.originalBytes) {
            restored = false;
            error = ERROR_WRITE_FAULT;
        }
    }

    RestoreError writeError = RestoreError::none;
    if (!restored) {
        writeError = error == ERROR_WRITE_FAULT
                         ? RestoreError::memory_verify_failed
                         : RestoreError::memory_write_failed;
        DWORD rollbackError = ERROR_SUCCESS;
        (void)WriteExact(
            api,
            process,
            restoration.patchAddress,
            restoration.patchedBytes,
            rollbackError);
    }

    ULONG ignoredProtection = 0U;
    const NTSTATUS protectionStatus = api.protectVirtualMemory(
        process,
        &protectedBase,
        &protectedSize,
        restoration.originalProtection,
        &ignoredProtection);
    const NTSTATUS flushStatus = api.flushInstructionCache(
        process,
        reinterpret_cast<PVOID>(restoration.patchAddress),
        restoration.originalBytes.size());

    if (!restored) {
        return RestoreResult{false, writeError, error};
    }
    if (!NtSuccess(protectionStatus)) {
        return RestoreResult{
            true,
            RestoreError::protection_restore_failed,
            api.ToWin32Error(protectionStatus),
        };
    }
    if (!NtSuccess(flushStatus)) {
        return RestoreResult{
            true,
            RestoreError::instruction_cache_flush_failed,
            api.ToWin32Error(flushStatus),
        };
    }
    return RestoreResult{true, RestoreError::none, ERROR_SUCCESS};
}

const wchar_t* RestoreErrorText(const RestoreError error) noexcept {
    switch (error) {
        case RestoreError::none: return L"success";
        case RestoreError::process_changed: return L"borrowed process handle changed";
        case RestoreError::memory_query_failed: return L"patch memory query failed";
        case RestoreError::patch_changed: return L"patch bytes no longer match";
        case RestoreError::protection_change_failed: return L"writable protection failed";
        case RestoreError::memory_write_failed: return L"original-byte write failed";
        case RestoreError::memory_verify_failed: return L"original-byte verification failed";
        case RestoreError::protection_restore_failed: return L"protection restoration failed";
        case RestoreError::instruction_cache_flush_failed: return L"instruction-cache flush failed";
        default: return L"unknown restoration error";
    }
}

void DebugRestorationMessage(
    const wchar_t* message,
    const PatchRestorationState& restoration,
    const DWORD error = ERROR_SUCCESS) noexcept {
    std::array<wchar_t, 512> buffer{};
    if (error == ERROR_SUCCESS) {
        (void)_snwprintf_s(
            buffer.data(),
            buffer.size(),
            _TRUNCATE,
            L"[RivalsSkinLoader] %ls: marker=%p getter=%p\n",
            message,
            reinterpret_cast<void*>(restoration.completionMarker),
            reinterpret_cast<void*>(restoration.patchAddress));
    } else {
        (void)_snwprintf_s(
            buffer.data(),
            buffer.size(),
            _TRUNCATE,
            L"[RivalsSkinLoader] %ls (Win32 error %lu): marker=%p getter=%p\n",
            message,
            error,
            reinterpret_cast<void*>(restoration.completionMarker),
            reinterpret_cast<void*>(restoration.patchAddress));
    }
    OutputDebugStringW(buffer.data());
}

NTSTATUS NTAPI RestorationMonitorThread(PVOID parameter) noexcept {
    std::unique_ptr<RestorationMonitorContext> context(
        static_cast<RestorationMonitorContext*>(parameter));
    if (context == nullptr) {
        return static_cast<NTSTATUS>(0xC000000DL);  // STATUS_INVALID_PARAMETER
    }

    const auto& api = NativeApi::Get();
    std::optional<std::uint64_t> firstCompletedValue;
    for (;;) {
        bool exited = false;
        DWORD error = ERROR_SUCCESS;
        if (!IsExpectedProcessRunning(
                api,
                context->process,
                context->restoration,
                exited,
                error)) {
            if (!exited) {
                DebugRestorationMessage(
                    L"restoration monitor stopped because the borrowed handle is no longer valid",
                    context->restoration,
                    error);
            }
            return 0;
        }

        std::uint64_t markerBits = 0U;
        if (!ReadObject(
                api,
                context->process,
                context->restoration.completionMarker,
                markerBits,
                error)) {
            DebugRestorationMessage(
                L"restoration monitor could not read the completion marker",
                context->restoration,
                error);
            return 0;
        }
        const double markerValue = std::bit_cast<double>(markerBits);
        if (std::isfinite(markerValue) && markerValue > 0.0) {
            if (firstCompletedValue == markerBits) {
                const RestoreResult restore = RestorePatchedMemory(
                    api, context->process, context->restoration);
                if (restore.restored && restore.error == RestoreError::none) {
                    DebugRestorationMessage(
                        L"startup completed and original getter bytes were restored",
                        context->restoration);
                } else {
                    DebugRestorationMessage(
                        RestoreErrorText(restore.error),
                        context->restoration,
                        restore.systemError);
                }
                return 0;
            }
            firstCompletedValue = markerBits;
        } else {
            firstCompletedValue.reset();
        }

        LARGE_INTEGER interval{};
        interval.QuadPart = kMonitorPollInterval100ns;
        const NTSTATUS delayStatus = api.delayExecution(FALSE, &interval);
        if (!NtSuccess(delayStatus)) {
            DebugRestorationMessage(
                L"restoration monitor delay failed",
                context->restoration,
                api.ToWin32Error(delayStatus));
            return 0;
        }
    }
}

bool StartRestorationMonitor(
    const NativeApi& api,
    const HANDLE process,
    const PatchRestorationState& restoration,
    DWORD& error) noexcept {
    auto context = std::unique_ptr<RestorationMonitorContext>(
        new (std::nothrow) RestorationMonitorContext{process, restoration});
    if (context == nullptr) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }

    HANDLE thread = nullptr;
    const NTSTATUS createStatus = api.createThreadEx(
        &thread,
        THREAD_ALL_ACCESS,
        nullptr,
        GetCurrentProcess(),
        FunctionAddress(&RestorationMonitorThread),
        context.get(),
        0U,
        0U,
        0U,
        0U,
        nullptr);
    if (!NtSuccess(createStatus) || thread == nullptr) {
        error = NtSuccess(createStatus)
                    ? ERROR_INVALID_HANDLE
                    : api.ToWin32Error(createStatus);
        return false;
    }

    (void)context.release();
    // This is the monitor thread's parent-owned handle, not the borrowed child
    // process handle. The child handle is neither duplicated nor closed.
    (void)api.close(thread);
    return true;
}

PatchResult PatchImpl(const HANDLE process) {
    const auto& api = NativeApi::Get();
    if (!api.available()) {
        return Failure(PatchError::native_api_unavailable, ERROR_PROC_NOT_FOUND);
    }

    DWORD error = ERROR_SUCCESS;
    const auto image = ReadRemoteImage(api, process, error);
    if (!image.has_value()) {
        const auto kind = error == ERROR_NOT_FOUND
                              ? PatchError::text_section_missing
                              : (error == ERROR_BAD_EXE_FORMAT
                                     ? PatchError::invalid_pe_image
                                     : PatchError::process_query_failed);
        return Failure(kind, error);
    }

    // Establish the complete restoration contract before changing any child
    // memory. Every marker failure below returns before NtProtectVirtualMemory
    // or NtWriteVirtualMemory can be reached.
    std::vector<std::uintptr_t> startupNames;
    if (!FindStartupFunctionName(
            api, process, image.value(), startupNames, error)) {
        return Failure(
            error == ERROR_NOACCESS ? PatchError::memory_query_failed
                                    : PatchError::memory_read_failed,
            error);
    }
    if (startupNames.empty()) {
        return Failure(PatchError::startup_name_not_found, ERROR_NOT_FOUND);
    }
    if (startupNames.size() != 1U) {
        return Failure(PatchError::startup_name_ambiguous, ERROR_DUP_NAME);
    }

    TextScanResult scan{};
    if (!ScanExecutableSection(
            api,
            process,
            image.value(),
            startupNames.front(),
            scan,
            error)) {
        return Failure(
            error == ERROR_NOACCESS ? PatchError::memory_query_failed
                                    : PatchError::memory_read_failed,
            error);
    }
    if (scan.signingCallSites.empty()) {
        return Failure(PatchError::signature_not_found, ERROR_NOT_FOUND);
    }
    if (scan.signingCallSites.size() != 1U) {
        return Failure(PatchError::signature_ambiguous, ERROR_DUP_NAME);
    }
    if (scan.startupNameReferences.empty()) {
        return Failure(
            PatchError::startup_reference_not_found, ERROR_NOT_FOUND);
    }
    if (scan.startupNameReferences.size() != 1U) {
        return Failure(
            PatchError::startup_reference_ambiguous, ERROR_DUP_NAME);
    }

    PatchResult result;
    result.callSite = scan.signingCallSites.front();
    PatchError markerError = PatchError::none;
    const auto completionMarker = FindStartupCompletionMarker(
        api,
        process,
        image.value(),
        scan.startupNameReferences.front(),
        markerError,
        error);
    if (!completionMarker.has_value()) {
        return Failure(markerError, error);
    }
    result.restoration.completionMarker = completionMarker.value();
    std::array<std::uint8_t, 5> callBytes{};
    if (!ReadExact(api, process, result.callSite, callBytes, error)) {
        return Failure(PatchError::memory_read_failed, error);
    }
    const auto getter = ResolveRelativeCallTarget(callBytes, result.callSite);
    if (!getter.has_value() ||
        !RangeFits(
            getter.value(), kGetterProbeSize,
            image->base, image->size)) {
        return Failure(PatchError::invalid_call_target, ERROR_BAD_EXE_FORMAT);
    }
    result.getter = getter.value();

    MEMORY_BASIC_INFORMATION getterMemory{};
    if (!QueryMemory(api, process, result.getter, getterMemory, error) ||
        !IsUsableRegion(getterMemory) ||
        !IsExecutableProtection(getterMemory.Protect)) {
        if (error == ERROR_SUCCESS) {
            error = ERROR_NOACCESS;
        }
        return Failure(PatchError::invalid_call_target, error);
    }

    std::array<std::uint8_t, kGetterProbeSize> getterBytes{};
    if (!ReadExact(api, process, result.getter, getterBytes, error)) {
        return Failure(PatchError::memory_read_failed, error);
    }
    constexpr std::array<std::uint8_t, 4> expectedPrologue = {0x48, 0x83, 0xEC, 0x28};
    if (!std::equal(
            expectedPrologue.begin(), expectedPrologue.end(), getterBytes.begin())) {
        return Failure(PatchError::invalid_call_target, ERROR_BAD_EXE_FORMAT);
    }

    const auto signingStorage = FindSigningKeyStorage(getterBytes, result.getter);
    if (!signingStorage.has_value()) {
        return Failure(PatchError::signing_storage_not_found, ERROR_NOT_FOUND);
    }
    result.signingStorage = signingStorage.value();
    if ((result.signingStorage & (alignof(std::uint64_t) - 1U)) != 0U ||
        !RangeFits(result.signingStorage, 16U, image->base, image->size)) {
        return Failure(PatchError::signing_storage_invalid, ERROR_BAD_EXE_FORMAT);
    }

    MEMORY_BASIC_INFORMATION storageMemory{};
    if (!QueryMemory(api, process, result.signingStorage, storageMemory, error) ||
        !IsUsableRegion(storageMemory) ||
        !IsWritableProtection(storageMemory.Protect) ||
        !RangeFits(
            result.signingStorage,
            16U,
            reinterpret_cast<std::uintptr_t>(storageMemory.BaseAddress),
            storageMemory.RegionSize)) {
        if (error == ERROR_SUCCESS) {
            error = ERROR_NOACCESS;
        }
        return Failure(PatchError::signing_storage_invalid, error);
    }

    const auto patch = BuildSigningGetterPatch(result.getter, result.signingStorage);
    if (!patch.has_value()) {
        return Failure(PatchError::patch_build_failed, ERROR_ARITHMETIC_OVERFLOW);
    }

    std::array<std::uint8_t, kSigningGetterPatchSize> original{};
    if (!ReadExact(api, process, result.getter, original, error)) {
        return Failure(PatchError::memory_read_failed, error);
    }
    result.restoration.processId = image->processId;
    result.restoration.imageBase = image->base;
    result.restoration.imageSize = image->size;
    result.restoration.patchAddress = result.getter;
    result.restoration.originalBytes = original;
    result.restoration.patchedBytes = patch.value();

    PVOID protectedBase = reinterpret_cast<PVOID>(result.getter);
    SIZE_T protectedSize = patch->size();
    ULONG oldProtection = 0;
    const NTSTATUS protectStatus = api.protectVirtualMemory(
        process,
        &protectedBase,
        &protectedSize,
        PAGE_EXECUTE_READWRITE,
        &oldProtection);
    if (!NtSuccess(protectStatus)) {
        return Failure(
            PatchError::protection_change_failed,
            api.ToWin32Error(protectStatus));
    }
    result.restoration.originalProtection = oldProtection;

    SIZE_T bytesWritten = 0;
    const NTSTATUS writeStatus = api.writeVirtualMemory(
        process,
        reinterpret_cast<PVOID>(result.getter),
        patch->data(),
        patch->size(),
        &bytesWritten);

    bool writeSucceeded = NtSuccess(writeStatus) && bytesWritten == patch->size();
    std::array<std::uint8_t, kSigningGetterPatchSize> verification{};
    if (writeSucceeded) {
        writeSucceeded = ReadExact(api, process, result.getter, verification, error);
        if (writeSucceeded && verification != patch.value()) {
            writeSucceeded = false;
            error = ERROR_WRITE_FAULT;
        }
    }
    if (!writeSucceeded) {
        SIZE_T ignored = 0;
        (void)api.writeVirtualMemory(
            process,
            reinterpret_cast<PVOID>(result.getter),
            original.data(),
            original.size(),
            &ignored);
    }

    ULONG ignoredProtection = 0;
    const NTSTATUS restoreStatus = api.protectVirtualMemory(
        process,
        &protectedBase,
        &protectedSize,
        oldProtection,
        &ignoredProtection);

    if (!writeSucceeded) {
        return Failure(
            NtSuccess(writeStatus) ? PatchError::patch_verify_failed
                                   : PatchError::memory_write_failed,
            NtSuccess(writeStatus)
                ? (bytesWritten == patch->size() ? error : ERROR_PARTIAL_COPY)
                : api.ToWin32Error(writeStatus));
    }

    result.patched = true;
    result.error = PatchError::none;
    result.systemError = ERROR_SUCCESS;
    if (!NtSuccess(restoreStatus)) {
        result.error = PatchError::protection_restore_failed;
        result.systemError = api.ToWin32Error(restoreStatus);
    }

    const NTSTATUS flushStatus = api.flushInstructionCache(
        process,
        reinterpret_cast<PVOID>(result.getter),
        patch->size());
    if (!NtSuccess(flushStatus)) {
        if (result.error == PatchError::none) {
            result.error = PatchError::instruction_cache_flush_failed;
            result.systemError = api.ToWin32Error(flushStatus);
        }
    }

    DWORD monitorError = ERROR_SUCCESS;
    if (!StartRestorationMonitor(
            api, process, result.restoration, monitorError)) {
        const RestoreResult rollback = RestorePatchedMemory(
            api, process, result.restoration);
        result.patched = !rollback.restored;
        result.restorationMonitorStarted = false;
        result.error = PatchError::restoration_monitor_start_failed;
        result.systemError = monitorError;
        return result;
    }
    result.restorationMonitorStarted = true;
    return result;
}

}  // namespace

PatchResult PatchSuspendedProcess(const HANDLE process) noexcept {
    if (process == nullptr || process == INVALID_HANDLE_VALUE) {
        return Failure(PatchError::process_query_failed, ERROR_INVALID_HANDLE);
    }
    try {
        return PatchImpl(process);
    } catch (...) {
        return Failure(PatchError::unexpected_exception, ERROR_UNHANDLED_EXCEPTION);
    }
}

const wchar_t* PatchErrorText(const PatchError error) noexcept {
    switch (error) {
        case PatchError::none: return L"success";
        case PatchError::native_api_unavailable: return L"native API unavailable";
        case PatchError::process_query_failed: return L"process query failed";
        case PatchError::image_base_read_failed: return L"image base read failed";
        case PatchError::invalid_pe_image: return L"invalid remote PE image";
        case PatchError::text_section_missing: return L"executable .text section missing";
        case PatchError::memory_query_failed: return L"virtual memory query failed";
        case PatchError::memory_read_failed: return L"virtual memory read failed";
        case PatchError::signature_not_found: return L"signature not found";
        case PatchError::signature_ambiguous: return L"signature matched more than once";
        case PatchError::invalid_call_target: return L"signature call target is invalid";
        case PatchError::signing_storage_not_found: return L"signing-key storage not found";
        case PatchError::signing_storage_invalid: return L"signing-key storage is invalid";
        case PatchError::startup_name_not_found: return L"startup function name not found";
        case PatchError::startup_name_ambiguous: return L"startup function name is ambiguous";
        case PatchError::startup_reference_not_found: return L"startup function reference not found";
        case PatchError::startup_reference_ambiguous: return L"startup function reference is ambiguous";
        case PatchError::startup_function_not_found: return L"startup runtime-function boundary not found";
        case PatchError::startup_marker_not_found: return L"startup completion marker store not found";
        case PatchError::startup_marker_ambiguous: return L"startup completion marker is ambiguous";
        case PatchError::startup_marker_invalid: return L"startup completion marker is invalid";
        case PatchError::patch_build_failed: return L"patch displacement cannot be encoded";
        case PatchError::protection_change_failed: return L"memory protection change failed";
        case PatchError::memory_write_failed: return L"virtual memory write failed";
        case PatchError::patch_verify_failed: return L"patch read-back verification failed";
        case PatchError::protection_restore_failed: return L"memory protection restore failed";
        case PatchError::instruction_cache_flush_failed: return L"instruction-cache flush failed";
        case PatchError::restoration_monitor_start_failed: return L"restoration monitor could not start";
        case PatchError::unexpected_exception: return L"unexpected patcher exception";
        default: return L"unknown patch error";
    }
}

}  // namespace rsl
