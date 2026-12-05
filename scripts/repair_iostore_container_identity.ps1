[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputUtoc,
    [Parameter(Mandatory)][string]$OutputUtoc,
    [Parameter(Mandatory)][string]$RawDirectory,
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'iostore_container_identity.psm1') -Force

$inputPath = [IO.Path]::GetFullPath($InputUtoc)
$outputPath = [IO.Path]::GetFullPath($OutputUtoc)
if ($inputPath -eq $outputPath) { throw 'InputUtoc and OutputUtoc must be different; repairs are written to a fresh candidate.' }
if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) { throw "Missing input UTOC: $inputPath" }
if (-not (Test-Path -LiteralPath $RawDirectory -PathType Container)) { throw "Missing raw extraction: $RawDirectory" }

$before = Get-IoStoreContainerIdentityAudit -UtocPath $inputPath -RawDirectory $RawDirectory
if (-not $before.UniqueContainerHeader) {
    throw "Cannot repair safely: expected one ContainerHeader chunk, found $($before.ContainerHeaderEntryCount)."
}
if (-not $before.PayloadFound) { throw 'Cannot repair safely: the decoded ContainerHeader payload is unavailable.' }

$chunkContainerId = $before.ContainerHeaderEntries[0].ChunkContainerId
if ($before.DecodedPayloadContainerId -ne $chunkContainerId) {
    throw "Cannot repair safely: chunk ID container value $chunkContainerId differs from decoded payload $($before.DecodedPayloadContainerId)."
}

$bytes = [IO.File]::ReadAllBytes($inputPath)
$containerFlags = $bytes[80]
if (($containerFlags -band 2) -ne 0) {
    throw 'Cannot patch a signed IoStore TOC without regenerating its signature.'
}

$headerChunkId = $before.ContainerHeaderEntries[0].RawChunkId
$replacement = [Convert]::FromHexString($headerChunkId.Substring(0, 16))
$outputParent = Split-Path $outputPath -Parent
New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
[Array]::Copy($replacement, 0, $bytes, 56, 8)
[IO.File]::WriteAllBytes($outputPath, $bytes)

$after = Get-IoStoreContainerIdentityAudit -UtocPath $outputPath -RawDirectory $RawDirectory
if (-not $after.Passed) { throw "Repaired UTOC did not pass the engine-style identity check: $($after.Failure)" }

$report = [pscustomobject]@{
    Passed = $true
    Method = 'Replace only Toc.ContainerId bytes 0x38-0x3f with the container ID already agreed by the sole ContainerHeader chunk ID and decoded FIoContainerHeader payload.'
    Input = [pscustomobject]@{
        Path = $inputPath
        Length = (Get-Item -LiteralPath $inputPath).Length
        Sha256 = (Get-FileHash -LiteralPath $inputPath -Algorithm SHA256).Hash
    }
    Output = [pscustomobject]@{
        Path = $outputPath
        Length = (Get-Item -LiteralPath $outputPath).Length
        Sha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
    }
    BytesChanged = '0x38-0x3f'
    Before = $before
    After = $after
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $fullReport = [IO.Path]::GetFullPath($ReportPath)
    $reportParent = Split-Path $fullReport -Parent
    New-Item -ItemType Directory -Path $reportParent -Force | Out-Null
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $fullReport -Encoding utf8NoBOM
}

$report | ConvertTo-Json -Depth 8
