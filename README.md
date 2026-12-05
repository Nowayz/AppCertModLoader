# AppCertModLoader

Offline PowerShell utilities for checking and repairing Unreal Engine IoStore container identities. Requires PowerShell 7.2 or newer.

## Check a container

```powershell
pwsh -File scripts/validate_iostore_container_identity.ps1 -CandidateUtoc /path/to/example.utoc
```

Pass `-RawDirectory` with a decoded raw extraction to check the header payload as well as the table of contents.

## Repair an unsigned container

```powershell
pwsh -File scripts/repair_iostore_container_identity.ps1 -InputUtoc /path/to/example.utoc -OutputUtoc /path/to/candidate.utoc -RawDirectory /path/to/extraction
```

Repair writes a separate candidate and requires the decoded header to agree with its chunk ID. Signed containers are rejected.
