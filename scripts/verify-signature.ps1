[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$GameExe
)

$ErrorActionPreference = 'Stop'
$resolvedGame = (Resolve-Path -LiteralPath $GameExe).Path
$rizin = Get-Command rizin -ErrorAction Stop
$rzBin = Get-Command rz-bin -ErrorAction Stop

Write-Host 'Game executable:' $resolvedGame
Get-FileHash -LiteralPath $resolvedGame -Algorithm SHA256 | Format-List

Write-Host 'Executable sections:'
& $rzBin.Source -S $resolvedGame |
    Select-String -Pattern '^\s*paddr|\-..x\s'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$searchCommand = 'e search.in=bin.sections.x; /x e8........488bf83970..0f84........; q'
$searchOutput = & $rizin.Source -q -e bin.strings=false -e scr.color=0 -c $searchCommand $resolvedGame
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$matches = @($searchOutput | Select-String -Pattern '0x[0-9a-fA-F]+\s+\d+\s+hit\.bytes')
Write-Host "Signature matches: $($matches.Count)"
$matches | ForEach-Object { $_.Line }

if ($matches.Count -ne 1) {
    Write-Error "Expected exactly one signature match; found $($matches.Count)."
    exit 1
}

$address = [regex]::Match($matches[0].Line, '0x[0-9a-fA-F]+').Value
Write-Host "Disassembly around $address`:"
& $rizin.Source -q -e bin.strings=false -e scr.color=0 -c "pd 12 @ $address; aoj 1 @ $address; q" $resolvedGame
exit $LASTEXITCODE
