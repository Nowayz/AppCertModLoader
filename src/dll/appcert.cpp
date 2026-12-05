#include "dll/create_process_hook.hpp"

#include <Windows.h>

extern "C" __declspec(dllexport) LONG WINAPI CreateProcessNotify(
    LPCWSTR applicationName,
    DWORD reason) noexcept {
    // Windows 11 reaches AppCert after NtCreateUserProcess has returned but
    // before CreateProcessInternalW resumes the new primary thread. Match both
    // sides of the launch here and synchronously install the pre-resume hook so
    // even this first process-creation call remains patchable.
    rsl::PrepareAppCertProcessCreation(applicationName, reason);
    return 0;  // STATUS_SUCCESS
}

#if defined(RSL_DEBUG_APPCERT_TESTING)
// Presence of this export lets the elevated test runner reject a Release DLL
// without executing any code from the candidate module.
extern "C" __declspec(dllexport) DWORD WINAPI RslDebugTestApiVersion() noexcept {
    return 3U;
}
#endif

BOOL WINAPI DllMain(
    const HINSTANCE instance,
    const DWORD reason,
    LPVOID reserved) {
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH) {
        (void)DisableThreadLibraryCalls(instance);
        // AppCert caches the exported callback, so the module remains loaded.
        // No hooks or worker threads are created at attach time; only an exact
        // callback match can arm the transient NtResumeThread hook.
    }
    return TRUE;
}
