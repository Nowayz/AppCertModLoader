# RivalsSkinLoader

RivalsSkinLoader is an x64 Windows AppCert DLL and elevated installer. In the
immediate `Marvel.exe` game-bootstrap process, only an AppCert callback for that
exact parent creating `Marvel-Win64-Shipping.exe` arms a transient
`NtResumeThread` hook. The hook identifies the still-suspended child and borrows
the process handle that `CreateProcessInternalW` already owns. The mapped
executable is patched before its primary thread runs, and the native resume byte
is then restored. A one-shot thread in `Marvel.exe` watches the child startup
marker and restores the getter's original bytes after pak loading completes. No
DLL is loaded into the game process, and the patch path does not open, duplicate,
close, or suspend the child process handle.

The implementation is intentionally narrow and fail-open: if any validation,
scan, marker resolution, protection change, write, or read-back check fails, the
child is resumed without a patch and normal process creation still succeeds. If
the restoration monitor cannot start, the patch is rolled back before resume.

> [!CAUTION]
> `AppCertDlls` is machine-wide, undocumented for this use, and can affect core
> Windows process creation. Test in a recoverable environment first. Modifying a
> competitive online game may also violate its terms or lead to account action.

## What is implemented

- Exact, case-insensitive target basename matching; command-line substrings do
  not match.
- Exact parent-child matching for the installed launch chain:
  `MarvelRivals_Launcher.exe` starts `Marvel.exe`, and only `Marvel.exe` creating
  `Marvel-Win64-Shipping.exe` can enter the suspend-and-patch path. Steam, Epic,
  Explorer, the launcher UI, and every other process remain inert.
- Thread-safe x64 hooking based on KrunkHook's one-byte `HLT` and
  vectored-exception design. Each matching AppCert callback arms only the
  still-upcoming native resume; after all concurrently armed callbacks finish,
  VEH redirection is disabled, the original byte is restored, and a one-
  100-nanosecond `NtDelayExecution` interval precedes trampoline release.
- Dynamic native API resolution for `NtQueryInformationProcess`,
  `NtQueryInformationThread`, `NtDelayExecution`,
  `NtQueryVirtualMemory`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`,
  `NtProtectVirtualMemory`, `NtFlushInstructionCache`, `NtCreateThreadEx`,
  `NtClose`, and `NtResumeThread`.
- Remote PEB and PE parsing, followed by a chunked scan of committed executable
  memory in `.text`.
- Update-resistant discovery of `GEnginePreInitPostStartupScreenEndTime`: locate
  the unique `FEngineLoop::PreInitPostStartupScreen` string, resolve its
  RIP-relative code reference, follow chained x64 unwind ranges to the logical
  function end, and validate the final timestamp store targets aligned,
  zero-initialized writable image data. No marker RVA is compiled in.
- Exactly-one-match enforcement and validation of the resolved call target,
  expected getter prologue, engine-owned signing-key storage, and page
  protections.
- A 24-byte in-place getter replacement. It zeros the existing delegate on every
  call and returns its address; no remote allocation or code cave is used.
- Read-back verification, original-page protection restoration, and instruction
  cache flushing.
- A parent-only one-shot monitor polls the marker through the borrowed handle at
  10 ms intervals. After two identical positive finite reads, it revalidates the
  PID, image base, and exact patch bytes, restores the saved 24 bytes and page
  protection, flushes the child instruction cache, and exits. It does not
  suspend the child.
- The production contract assumes the launcher uses ordinary `CreateProcessW`;
  caller-requested `CREATE_SUSPENDED` is intentionally outside scope. The
  caller's `PROCESS_INFORMATION` handles are never closed.
- Elevated install, PE/export validation without loading the candidate DLL,
  restricted ACLs, registration, status, and delete-only-our-value uninstall.
- Static Visual C++ runtime linkage, so the AppCert DLL has no VC redistributable
  dependency.

## Build

Requirements: Windows, CMake 3.25+, and an x64 MSVC toolchain.

```powershell
./scripts/build.ps1 -Configuration Release
```

Outputs:

```text
build/Release/RivalsSkinLoader.dll
build/Release/RivalsSkinLoaderInstaller.exe
```

The script builds with warnings as errors and runs core, PE-export, negative PE,
and transient-resume integration tests. The integration fixture simulates the
AppCert callback and exercises the full remote-scan/patch/resume/retire path
without the registry or real game. The build has no package download step or
external hook/disassembler dependency.

## Debug AppCert system test

The normal CTest integration test deliberately avoids machine-wide state. A
separate Debug-only suite exercises the actual Windows AppCert loading path:

```powershell
# Run from an elevated PowerShell window.
./scripts/run-appcert-debug-test.ps1
```

The suite builds six synthetic helper applications and then performs these checks:

1. While the AppCert key is still empty, the elevated runner launches a cleanup
   watchdog. After registration, it starts `RslAppCertInertHost.exe` inside a
   kill-on-close job. That host primes AppCert, verifies the DLL stays mapped
   without altering either native hook point, creates a second child to catch a
   dangling callback caused by an unsafe self-unload, and launches the exact
   mock target to prove a matching child from the wrong parent is not patched.
2. `RslAppCertTestParent.exe` launches the mock target as its very first child,
   proving the AppCert callback can install the pre-resume hook during the
   already-running Win32 creation path and patch before entry-point execution.
   It then verifies the expected DLL path, confirms `NtCreateUserProcess` was
   never changed and `NtResumeThread` was restored, and creates an unrelated
   child while no native hook is armed.
3. It launches the synthetic `Marvel-Win64-Shipping.exe`, whose PE contains the
   current scan pattern, dynamic post-startup marker, and a nonempty signing
   delegate. The mock exits zero only when the parent patches it before its
   entry point and restores the getter after the marker is published.
4. It rearms and retires the hook repeatedly, then launches twelve sequential
   and sixteen concurrent target children to catch lifetime, handle,
   exception-dispatch, and reclamation failures. A kill-on-close job contains
   the entire probe tree.

This test is intentionally **not** registered with CTest. Its runner accepts
only a Debug DLL containing the test marker export, and only Debug builds
allowlist the uniquely named probe parent. Before writing anything, it refuses
to run if the 64-bit `AppCertDlls` key contains any value. It adds only
`RivalsSkinLoaderDebugTest`, waits for the probe, then deletes and flushes that
value on success or failure. If cleanup itself fails, the runner prints the
exact elevated `reg.exe delete` recovery command. It never starts or modifies
the real game: the runner requires a synthetic-marker export from the mock
target before registration. A separate watchdog inherits the elevated token
and begins waiting before registration, removing only the temporary value if
the runner itself crashes or is terminated.

The inert host and probe parent also have `--direct-load` modes. The probe mode
invokes the exported callback immediately before normal `CreateProcessW` to
exercise transient arming without touching the registry. Debug CTest runs both
automatically; Release CTest reports them as skipped because Release DLLs
intentionally omit the Debug marker and probe-parent allowlist.

## Verify the current game signature

The runtime scanner always fails open when the pattern is stale or ambiguous.
If Rizin is installed, inspect a game update before registration:

```powershell
./scripts/verify-signature.ps1 `
  -GameExe 'C:\Program Files (x86)\Steam\steamapps\common\MarvelRivals\MarvelGame\Marvel\Binaries\Win64\Marvel-Win64-Shipping.exe'
```

The script prints the file hash, executable sections, match count, and call-site
disassembly. A supported build must have exactly one match.

## Install, inspect, and uninstall

Run the Release installer from an elevated terminal, or allow its embedded UAC
manifest to elevate it:

```powershell
./build/Release/RivalsSkinLoaderInstaller.exe install
./build/Release/RivalsSkinLoaderInstaller.exe status
./build/Release/RivalsSkinLoaderInstaller.exe uninstall
```

`install --dll <path>` can validate and install a DLL from another location. The
default source is `RivalsSkinLoader.dll` next to the installer. Installation
copies it to `%ProgramFiles%\RivalsSkinLoader`, applies a protected DACL, and
writes only this value:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls
  RivalsSkinLoader = C:\Program Files\RivalsSkinLoader\RivalsSkinLoader.dll
```

The installer does not remove or edit any other AppCert value. If the installed
DLL is still mapped during uninstall, its deletion is scheduled for the next
reboot after registration has been removed.

This repository's build was not registered automatically; installation changes
machine-wide state and is left as an explicit administrator action.

The locally produced binaries are not Authenticode-signed. For distribution or
use on a Windows policy that requires trusted AppCert modules, sign both release
artifacts with an appropriate trusted code-signing certificate before install.

## Diagnostics

The DLL emits concise messages prefixed with `[RivalsSkinLoader]` through
`OutputDebugStringW`. Sysinternals DebugView or a debugger can show the resolved
call, getter, storage, completion-marker addresses, restoration result, or the
fail-open reason.

Two AppCert constraints matter operationally:

1. Windows caches the exported callback address. Calling `FreeLibrary` from an
   unrelated process would leave a dangling callback and risk crashing its next
   process creation, so unrelated processes remain loaded but entirely inert.
2. AppCert is initialized during a process-creation call, after the entry to
   `CreateProcessInternalW` and, on the tested Windows 11 build, after
   `NtCreateUserProcess` has returned. The exported callback therefore installs
   the still-upcoming `NtResumeThread` hook synchronously. That hook resolves
   the resumed thread's owning PID, searches only the current parent's handle
   snapshot for an already-owned process handle with the required rights,
   rechecks the exact parent-child pair, and borrows that handle while patching
   before allowing the resume. It never closes that borrowed handle. After the
   original resume returns, the hook is disabled on the VEH side, its original
   byte is restored, and its trampoline is reclaimed after a 100-nanosecond
   native delay. This covers the target even when it is the parent's first
   process creation; later creations receive the same AppCert callback and
   repeat the transient lifecycle.

The DLL is x64-only. Every likely parent on the development machine was verified
as x64. Do not register it on a machine where the actual launching parent is
32-bit.

## Current signature evidence

On 2026-08-28 the locally installed executable had:

```text
SHA-256  AB20689A7E42FD070E948B46E574740B9359BE584015D02178FD438A73613BD1
.text    VA 0x140001000, virtual size 0x0A133000
match    0x140EB370E (one match)
getter   0x140F01CA0
storage  0x14F534B50
name     0x14AF31660 (unique FEngineLoop::PreInitPostStartupScreen string)
routine  0x14433DCB0-0x144340017 (five chained unwind ranges)
marker   0x14F5361F8 (store at 0x14433FFF4)
```

Rizin confirmed the match as a relative `call 0x140F01CA0`, followed by the
expected result move and delegate-size comparison. The getter contains two
return paths that both resolve to the same engine-owned storage. The startup
routine's final `mulsd`/`addsd`/`movsd` sequence resolves the writable marker
without relying on any of the listed build-specific addresses.

The scanner pattern and delegate semantics were derived from the current
[oZanderr/rivals-sigbypass](https://github.com/oZanderr/rivals-sigbypass)
implementation at commit `872e340ac6b938bdfa69737e69517ce7b7e3728f` (version
0.1.1). The parent hook is an in-tree modernization of
[Nowayz/KrunkHook](https://github.com/Nowayz/KrunkHook) at commit
`27997c0e6a38d74a8b28a409b7faa87dafb340c7`. Its original `udis86`
dependency was replaced with a conservative decoder that rejects relative or
RIP-relative first instructions instead of relocating them unsafely.
