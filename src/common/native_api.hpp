#pragma once

#include <Windows.h>
#include <winternl.h>

namespace rsl {

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(
    HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
using NtQueryVirtualMemoryFn = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
using NtReadVirtualMemoryFn = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using NtWriteVirtualMemoryFn = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, const VOID*, SIZE_T, PSIZE_T);
using NtProtectVirtualMemoryFn = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
using NtFlushInstructionCacheFn = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, SIZE_T);
using NtDelayExecutionFn = NTSTATUS(NTAPI*)(BOOLEAN, PLARGE_INTEGER);
using NtCreateThreadExFn = NTSTATUS(NTAPI*)(
    PHANDLE,
    ACCESS_MASK,
    POBJECT_ATTRIBUTES,
    HANDLE,
    PVOID,
    PVOID,
    ULONG,
    SIZE_T,
    SIZE_T,
    SIZE_T,
    PVOID);
using NtCloseFn = NTSTATUS(NTAPI*)(HANDLE);
using RtlNtStatusToDosErrorFn = ULONG(NTAPI*)(NTSTATUS);

class NativeApi final {
public:
    [[nodiscard]] static const NativeApi& Get() noexcept;
    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] DWORD ToWin32Error(NTSTATUS status) const noexcept;

    NtQueryInformationProcessFn queryInformationProcess = nullptr;
    NtQueryVirtualMemoryFn queryVirtualMemory = nullptr;
    NtReadVirtualMemoryFn readVirtualMemory = nullptr;
    NtWriteVirtualMemoryFn writeVirtualMemory = nullptr;
    NtProtectVirtualMemoryFn protectVirtualMemory = nullptr;
    NtFlushInstructionCacheFn flushInstructionCache = nullptr;
    NtDelayExecutionFn delayExecution = nullptr;
    NtCreateThreadExFn createThreadEx = nullptr;
    NtCloseFn close = nullptr;

private:
    NativeApi() noexcept;

    RtlNtStatusToDosErrorFn statusToDosError_ = nullptr;
};

[[nodiscard]] constexpr bool NtSuccess(const NTSTATUS status) noexcept {
    return status >= 0;
}

}  // namespace rsl
