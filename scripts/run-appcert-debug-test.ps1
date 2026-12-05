[CmdletBinding()]
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$sourceRoot = Split-Path -Parent $PSScriptRoot
$buildRoot = Join-Path $sourceRoot 'build'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdministrator = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdministrator) {
    throw 'Open an elevated PowerShell window and run this script again.'
}

if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot 'build.ps1') -Configuration Debug
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$debugRoot = Join-Path $buildRoot 'Debug'
$runner = Join-Path $debugRoot 'RslAppCertDebugRunner.exe'
$dll = Join-Path $debugRoot 'RivalsSkinLoader.dll'
$inertHost = Join-Path $debugRoot 'RslAppCertInertHost.exe'
$parent = Join-Path $debugRoot 'RslAppCertTestParent.exe'
$mockTarget = Join-Path $debugRoot 'Marvel-Win64-Shipping.exe'
$noOpChild = Join-Path $debugRoot 'RslNoopChild.exe'
$watchdog = Join-Path $debugRoot 'RslAppCertCleanupWatchdog.exe'

foreach ($artifact in @(
        $runner, $dll, $inertHost, $parent, $mockTarget, $noOpChild, $watchdog)) {
    if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
        throw "Missing Debug test artifact: $artifact"
    }
}

Write-Host 'This test temporarily adds one machine-wide AppCertDlls value.'
Write-Host 'It refuses to start when any AppCert value already exists.'
& $runner $dll $inertHost $parent $mockTarget $noOpChild $watchdog
exit $LASTEXITCODE
