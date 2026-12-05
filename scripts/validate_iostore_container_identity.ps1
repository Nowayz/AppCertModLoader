[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CandidateUtoc,
    [string]$RawDirectory,
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'iostore_container_identity.psm1') -Force
$audit = Get-IoStoreContainerIdentityAudit -UtocPath $CandidateUtoc -RawDirectory $RawDirectory

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $fullReport = [IO.Path]::GetFullPath($ReportPath)
    $parent = Split-Path $fullReport -Parent
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    $audit | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $fullReport -Encoding utf8NoBOM
}

$audit | ConvertTo-Json -Depth 6
if (-not $audit.Passed) { exit 1 }
