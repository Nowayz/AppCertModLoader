Set-StrictMode -Version Latest

function ConvertTo-LowerHex {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return [Convert]::ToHexString($Bytes).ToLowerInvariant()
}

function Get-IoStoreContainerIdentityAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$UtocPath,
        [string]$RawDirectory
    )

    $resolvedUtoc = [IO.Path]::GetFullPath($UtocPath)
    if (-not (Test-Path -LiteralPath $resolvedUtoc -PathType Leaf)) {
        throw "Missing UTOC: $resolvedUtoc"
    }

    $bytes = [IO.File]::ReadAllBytes($resolvedUtoc)
    if ($bytes.Length -lt 100) { throw "UTOC is too short to contain a valid header: $resolvedUtoc" }

    $magic = [Text.Encoding]::ASCII.GetString($bytes, 0, 16)
    if ($magic -ne '-==--==--==--==-') { throw "Invalid UTOC magic: $resolvedUtoc" }

    $headerSize = [BitConverter]::ToUInt32($bytes, 20)
    $entryCount = [BitConverter]::ToUInt32($bytes, 24)
    $tocContainerId = [BitConverter]::ToUInt64($bytes, 56)
    $chunkTableEnd = [uint64]$headerSize + ([uint64]$entryCount * 12)
    if ($headerSize -lt 100 -or $chunkTableEnd -gt $bytes.Length) {
        throw "UTOC chunk-ID table is outside the file: headerSize=$headerSize entryCount=$entryCount length=$($bytes.Length)"
    }

    $expected = [byte[]]::new(12)
    [BitConverter]::GetBytes($tocContainerId).CopyTo($expected, 0)
    $expected[11] = 6 # EIoChunkType5::ContainerHeader
    $expectedChunkId = ConvertTo-LowerHex $expected

    $headerEntries = [Collections.Generic.List[object]]::new()
    for ($index = 0; $index -lt $entryCount; $index++) {
        $offset = [int]$headerSize + ($index * 12)
        $chunkId = [byte[]]::new(12)
        [Array]::Copy($bytes, $offset, $chunkId, 0, 12)
        if ($chunkId[11] -ne 6) { continue }
        $payloadId = [BitConverter]::ToUInt64($chunkId, 0)
        $headerEntries.Add([pscustomobject]@{
            TocEntryIndex = $index
            RawChunkId = ConvertTo-LowerHex $chunkId
            ChunkContainerId = ('0x{0:x16}' -f $payloadId)
            MatchesAdvertisedContainerId = $payloadId -eq $tocContainerId
        })
    }

    $uniqueHeader = $headerEntries.Count -eq 1
    $chunkIdMatches = $uniqueHeader -and $headerEntries[0].RawChunkId -ceq $expectedChunkId
    $payloadChecked = -not [string]::IsNullOrWhiteSpace($RawDirectory)
    $payloadFound = $false
    $decodedPayloadId = $null
    $payloadMatches = $null
    $payloadPath = $null

    if ($payloadChecked -and $uniqueHeader) {
        $resolvedRaw = [IO.Path]::GetFullPath($RawDirectory)
        $candidateRoots = @($resolvedRaw, (Join-Path $resolvedRaw 'chunks'))
        foreach ($root in $candidateRoots) {
            $candidate = Join-Path $root $headerEntries[0].RawChunkId
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $payloadPath = $candidate
                break
            }
        }
        if ($null -ne $payloadPath) {
            $payload = [IO.File]::ReadAllBytes($payloadPath)
            $payloadFound = $payload.Length -ge 16
            if ($payloadFound) {
                $decoded = [BitConverter]::ToUInt64($payload, 8)
                $decodedPayloadId = ('0x{0:x16}' -f $decoded)
                $payloadMatches = $decoded -eq $tocContainerId
            }
        }
        if (-not $payloadFound) { $payloadMatches = $false }
    }

    $passed = $uniqueHeader -and $chunkIdMatches -and (-not $payloadChecked -or $payloadMatches -eq $true)
    return [pscustomobject]@{
        Passed = $passed
        UtocPath = $resolvedUtoc
        UtocLength = $bytes.Length
        HeaderSize = $headerSize
        EntryCount = $entryCount
        AdvertisedContainerId = ('0x{0:x16}' -f $tocContainerId)
        EngineLookupChunkId = $expectedChunkId
        ContainerHeaderEntryCount = $headerEntries.Count
        ContainerHeaderEntries = @($headerEntries)
        UniqueContainerHeader = $uniqueHeader
        ChunkIdMatchesEngineLookup = $chunkIdMatches
        PayloadChecked = $payloadChecked
        PayloadFound = $payloadFound
        PayloadPath = $payloadPath
        DecodedPayloadContainerId = $decodedPayloadId
        PayloadMatchesAdvertisedContainerId = $payloadMatches
        Failure = if ($passed) { $null } elseif (-not $uniqueHeader) {
            "Expected exactly one ContainerHeader chunk; found $($headerEntries.Count)."
        } elseif (-not $chunkIdMatches) {
            "Toc.ContainerId resolves to $expectedChunkId, but the stored ContainerHeader chunk is $($headerEntries[0].RawChunkId)."
        } elseif ($payloadChecked -and -not $payloadFound) {
            'The extracted ContainerHeader payload was not found or was shorter than 16 bytes.'
        } else {
            "The decoded FIoContainerHeader.container_id ($decodedPayloadId) does not match Toc.ContainerId (0x$('{0:x16}' -f $tocContainerId))."
        }
    }
}

Export-ModuleMember -Function Get-IoStoreContainerIdentityAudit
