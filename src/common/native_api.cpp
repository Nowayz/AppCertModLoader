#include "common/native_api.hpp"

#include <cstring>
#include <type_traits>

namespace rsl {
namespace {

template <typename Function>
void ResolveExport(
    const HMODULE module,
    const char* name,
    Function& destination) noexcept {
    static_assert(std::is_pointer_v<Function>);
    static_assert(sizeof(Function) == sizeof(FARPROC));
    const FARPROC address = GetProcAddress(module, name);
    std::memcpy(&destination, &address, sizeof(destination));
}

}  // namespace

NativeApi::NativeApi() noexcept {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return;
    }
    ResolveExport(ntdll, "NtQueryInformationProcess", queryInformationProcess);
    ResolveExport(ntdll, "NtQueryVirtualMemory", queryVirtualMemory);
    ResolveExport(ntdll, "NtReadVirtualMemory", readVirtualMemory);
    ResolveExport(ntdll, "NtWriteVirtualMemory", writeVirtualMemory);
    ResolveExport(ntdll, "NtProtectVirtualMemory", protectVirtualMemory);
    ResolveExport(ntdll, "NtFlushInstructionCache", flushInstructionCache);
    ResolveExport(ntdll, "NtDelayExecution", delayExecution);
    ResolveExport(ntdll, "NtCreateThreadEx", createThreadEx);
    ResolveExport(ntdll, "NtClose", close);
    ResolveExport(ntdll, "RtlNtStatusToDosError", statusToDosError_);
}

const NativeApi& NativeApi::Get() noexcept {
    static const NativeApi api;
    return api;
}

bool NativeApi::available() const noexcept {
    return queryInformationProcess != nullptr && queryVirtualMemory != nullptr &&
           readVirtualMemory != nullptr && writeVirtualMemory != nullptr &&
           protectVirtualMemory != nullptr && flushInstructionCache != nullptr &&
           delayExecution != nullptr && createThreadEx != nullptr &&
           close != nullptr;
}

DWORD NativeApi::ToWin32Error(const NTSTATUS status) const noexcept {
    return statusToDosError_ == nullptr
               ? ERROR_GEN_FAILURE
               : static_cast<DWORD>(statusToDosError_(status));
}

}  // namespace rsl
