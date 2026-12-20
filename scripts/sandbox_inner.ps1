#requires -Version 5.1
<#
.SYNOPSIS
  Isolated guest runner executed inside Windows Sandbox for Malaz static-only lab scans.

.DESCRIPTION
  Implements Spec 017 §3.2:
  1. Runs lab_guard.ps1 -SandboxGuest -SkipEicar BEFORE creating any file in OutDir.
  2. Verifies SHA-256 of every staged ZIP against bad_zips_sha256.json.
  3. Performs a 7z l -slt pre-extract check strictly AFTER the '----------' separator
     (rejecting path traversal, drive/ADS colons, control chars, reserved Windows
     device names, symlinks, hardlinks, and reparse attributes).
  4. Extracts each ZIP with '7z e -y -bd -aou' (NO -snld!) into a fresh per-ZIP temp
     directory, inspects with -Force -Recurse (rejecting reparse points & nested files),
     verifies SHA-256 via -LiteralPath against manifest.json, and moves into WorkDir\bad.
  5. Verifies full chain-of-custody for all malicious AND benign manifest entries.
  6. Runs Malaz.exe --evaluate WorkDir\bad InDir\benign --static-only.
  7. Atomically writes DONE.json in finally (DONE.json.tmp -> DONE.json) and optionally
     triggers shutdown.exe /s /t 2 /f.
#>
[CmdletBinding()]
param(
    [string]$InDir          = "C:\Users\WDAGUtilityAccount\Desktop\lab_in",
    [string]$MalazDir       = "C:\Users\WDAGUtilityAccount\Desktop\lab_malaz",
    [string]$OutDir         = "C:\Users\WDAGUtilityAccount\Desktop\lab_out",
    [string]$WorkDir        = "C:\sandbox_work",
    [string]$TmpDir         = "C:\sandbox_tmp",
    [string]$GuardStatePath = "",
    [string]$LabExtrasDir   = "C:\LabExtras",
    [string[]]$DieCandidatesOverride = @(),
    [switch]$EnforceIsolationCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedUtc = (Get-Date).ToUniversalTime().ToString('o')
$origLocalAppData = [string]$env:LOCALAPPDATA
$logBuffer = New-Object System.Collections.ArrayList
$logActive = $false
$logPath = Join-Path $OutDir 'sandbox.log'

$status = 'error'
$exitCode = 1
$manifestSha = ''
$engineProfile = 'static_only'
$guestMode = 'sandbox'
$noRemediate = $false
$runId = ''
$avEngines = 'disabled'
$defenderSigVersion = ''
$defenderSigDateUtc = ''
$clamavSigVersion = ''
$clamavSigDateUtc = ''
$samplesExtracted = 0
$hashMismatches = 0
$errorDetail = ''
$autoShutdown = $false
$prevPathEnv = [string]$env:PATH
$pathModified = $false
$isolationPreflight = $null
$extrasLoaded = $null

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Append-Utf8NoBom {
    param([string]$Path, [string]$Line)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Line + "`n", $enc)
}

function Test-IsReparsePoint {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    } catch {
        return $false
    }
}

function Test-OfflineExtrasIsolation {
    param(
        [string]$MalazBundleDir,
        [string[]]$DieCandidates,
        [string[]]$LocalAppDataDirs = @()
    )
    $dieHits = New-Object System.Collections.ArrayList
    foreach ($cand in $DieCandidates) {
        if ([string]::IsNullOrWhiteSpace($cand)) { continue }
        try {
            $expandedCand = [System.Environment]::ExpandEnvironmentVariables($cand.Trim().Trim('"'))
            if (-not [string]::IsNullOrWhiteSpace($expandedCand) -and (Test-Path -LiteralPath $expandedCand -PathType Leaf)) {
                [void]$dieHits.Add($expandedCand)
            }
        } catch { continue }
    }
    # Match src/malaz/core/toolpath.py:which_absolute() + shutil.which("diec"):
    # expand %VAR% entries, require rooted paths, probe diec + PATHEXT variants,
    # and skip malformed PATH segments instead of crashing pre-flight.
    $dieNamesSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$dieNamesSet.Add('diec')
    [void]$dieNamesSet.Add('diec.exe')
    $pathExtRaw = [string]$env:PATHEXT
    if ([string]::IsNullOrWhiteSpace($pathExtRaw)) {
        $pathExtRaw = '.COM;.EXE;.BAT;.CMD'
    }
    foreach ($ext in ($pathExtRaw -split ';')) {
        $e = $ext.Trim()
        if ($e.StartsWith('.') -and $e.Length -gt 1) {
            [void]$dieNamesSet.Add("diec$e")
        }
    }
    $pathEnv = [string]$env:PATH
    foreach ($dir in ($pathEnv -split ';')) {
        $trimmed = $dir.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        try {
            $expandedDir = [System.Environment]::ExpandEnvironmentVariables($trimmed)
            if ([string]::IsNullOrWhiteSpace($expandedDir) -or -not [System.IO.Path]::IsPathRooted($expandedDir)) {
                continue
            }
            foreach ($binName in $dieNamesSet) {
                $probe = Join-Path $expandedDir $binName
                if (Test-Path -LiteralPath $probe -PathType Leaf) {
                    [void]$dieHits.Add($probe)
                }
            }
        } catch { continue }
    }

    $yaraExtHits = New-Object System.Collections.ArrayList
    $yaraRoot = Join-Path $MalazBundleDir 'rules\yara'
    foreach ($feedSub in @('external', 'signature_base')) {
        $feedDir = Join-Path $yaraRoot $feedSub
        if (Test-Path -LiteralPath $feedDir -PathType Container) {
            $found = @(Get-ChildItem -LiteralPath $feedDir -File -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension.ToLowerInvariant() -in @('.yarx', '.yarc', '.yar', '.yara') })
            foreach ($f in $found) {
                [void]$yaraExtHits.Add($f.FullName)
            }
        }
    }

    $feedHits = New-Object System.Collections.ArrayList
    $checkedHashesDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $ladCandidates = New-Object System.Collections.ArrayList
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { [void]$ladCandidates.Add([string]$env:LOCALAPPDATA) }
    foreach ($lad in $LocalAppDataDirs) {
        if (-not [string]::IsNullOrWhiteSpace($lad)) { [void]$ladCandidates.Add([string]$lad) }
    }
    foreach ($ladRoot in $ladCandidates) {
        $hashesDir = Join-Path $ladRoot 'Malaz\hashes'
        if (-not $checkedHashesDirs.Add($hashesDir)) { continue }
        if (Test-Path -LiteralPath $hashesDir -PathType Container) {
            foreach ($feedFile in @('urls.sha256', 'domains.txt', 'netze.txt', 'blocklist.sha256')) {
                $fp = Join-Path $hashesDir $feedFile
                if (Test-Path -LiteralPath $fp -PathType Leaf) {
                    [void]$feedHits.Add($feedFile)
                }
            }
        }
        $userDieExe = Join-Path $ladRoot 'Malaz\tools\die\diec.exe'
        if (Test-Path -LiteralPath $userDieExe -PathType Leaf) {
            [void]$dieHits.Add($userDieExe)
        }
        $userYaraRoot = Join-Path $ladRoot 'Malaz\rules\yara'
        foreach ($feedSub in @('external', 'signature_base')) {
            $userFeedDir = Join-Path $userYaraRoot $feedSub
            if (Test-Path -LiteralPath $userFeedDir -PathType Container) {
                $foundUser = @(Get-ChildItem -LiteralPath $userFeedDir -File -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension.ToLowerInvariant() -in @('.yarx', '.yarc', '.yar', '.yara') })
                foreach ($uf in $foundUser) {
                    [void]$yaraExtHits.Add($uf.FullName)
                }
            }
        }
    }

    $reasons = New-Object System.Collections.ArrayList
    if ($dieHits.Count -gt 0) { [void]$reasons.Add("die=$($dieHits.Count)") }
    if ($yaraExtHits.Count -gt 0) { [void]$reasons.Add("yara_ext=$($yaraExtHits.Count)") }
    if ($feedHits.Count -gt 0) { [void]$reasons.Add("feeds=$($feedHits -join '+')") }

    return [ordered]@{
        die      = ($dieHits.Count -gt 0)
        yara_ext = ($yaraExtHits.Count -gt 0)
        feeds    = $feedHits.Count
        detail   = ($reasons -join ', ')
    }
}

function Write-LabLog {
    param([string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString('o')
    $entry = "[$ts] $Message"
    if ($script:logActive) {
        try { Append-Utf8NoBom -Path $script:logPath -Line $entry } catch { }
    } else {
        [void]$script:logBuffer.Add($entry)
    }
}

function Flush-LabLog {
    $script:logActive = $true
    foreach ($line in $script:logBuffer) {
        try { Append-Utf8NoBom -Path $script:logPath -Line $line } catch { }
    }
    $script:logBuffer.Clear()
}

function Test-UnsafeArchiveMemberPath {
    param([string]$MemberPath)
    if ([string]::IsNullOrWhiteSpace($MemberPath)) { return "empty member path" }
    if ($MemberPath.StartsWith('/') -or $MemberPath.StartsWith('\')) { return "absolute member path" }
    if ($MemberPath.Contains(':')) { return "colon/ADS in member path" }
    foreach ($ch in $MemberPath.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -lt 32 -or $code -eq 127) { return "control char in member path" }
    }
    $segments = $MemberPath -split '[/\\]'
    foreach ($seg in $segments) {
        if ($seg -eq '..') { return "parent traversal segment" }
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $stem = ($seg -split '\.')[0]
        if ($stem -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            return "reserved Windows device name: $seg"
        }
    }
    return $null
}

function Test-SevenZipPreExtract {
    param(
        [string]$SevenZipExe,
        [string]$ZipPath,
        [string]$Password
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = & $SevenZipExe l -slt "-p$Password" -- $ZipPath 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) {
        return "7z l -slt failed with exit code $rc"
    }

    $seenSep = $false
    $blocks = New-Object System.Collections.ArrayList
    $cur = @{}

    foreach ($rawLine in $lines) {
        $line = [string]$rawLine
        if (-not $seenSep) {
            if ($line.Trim() -eq '----------') {
                $seenSep = $true
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($cur.Count -gt 0) {
                [void]$blocks.Add($cur)
                $cur = @{}
            }
            continue
        }
        $eq = $line.IndexOf(' = ')
        if ($eq -gt 0) {
            $k = $line.Substring(0, $eq).Trim()
            $v = $line.Substring($eq + 3).Trim()
            $cur[$k] = $v
        }
    }
    if ($cur.Count -gt 0) {
        [void]$blocks.Add($cur)
    }
    if (-not $seenSep) {
        return "7z l -slt output missing '----------' separator"
    }
    if ($blocks.Count -eq 0) {
        return "7z l -slt reported 0 member blocks"
    }

    $fileMembers = 0
    foreach ($blk in $blocks) {
        $mPath = if ($blk.ContainsKey('Path')) { [string]$blk['Path'] } else { '' }
        $badPath = Test-UnsafeArchiveMemberPath -MemberPath $mPath
        if ($badPath) {
            return "unsafe member path '$mPath': $badPath"
        }
        if ($blk.ContainsKey('Symbolic Link') -and -not [string]::IsNullOrWhiteSpace([string]$blk['Symbolic Link'])) {
            return "symbolic link member rejected: $mPath"
        }
        if ($blk.ContainsKey('Hard Link') -and -not [string]::IsNullOrWhiteSpace([string]$blk['Hard Link'])) {
            return "hard link member rejected: $mPath"
        }
        if ($blk.ContainsKey('Attributes')) {
            $attr = [string]$blk['Attributes']
            if ($attr -match '(?i)(?:^|\s)l[rwxstST-]{9}' -or $attr -cmatch '^[A-Z.]*L') {
                return "symlink/reparse attribute rejected ($attr): $mPath"
            }
        }
        $isFolder = ($blk.ContainsKey('Folder') -and ([string]$blk['Folder'] -eq '+'))
        if (-not $isFolder) {
            $fileMembers++
        }
    }
    if ($fileMembers -eq 0) {
        return "ZIP contains 0 regular file members"
    }
    return $null
}

try {
    # Prepare isolated temp/work directories
    foreach ($d in @($TmpDir, $WorkDir, (Join-Path $WorkDir 'bad'))) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }
    }
    $env:TEMP = $TmpDir
    $env:TMP = $TmpDir
    $env:LOCALAPPDATA = $TmpDir

    Write-LabLog "sandbox_inner starting (InDir=$InDir, MalazDir=$MalazDir, OutDir=$OutDir)"

    # Load sandbox_cfg.json
    $cfgPath = Join-Path $InDir 'sandbox_cfg.json'
    if (-not (Test-Path -LiteralPath $cfgPath -PathType Leaf)) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "sandbox_cfg.json missing: $cfgPath"
        throw $errorDetail
    }
    $cfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $manifestSha = [string]$cfg.manifest_sha256
    $zipPassword = [string]$cfg.zip_password
    $autoShutdown = [bool]$cfg.auto_shutdown
    $engineProfile = [string]$cfg.engine_profile
    if ($cfg.PSObject.Properties['guest_mode'] -and -not [string]::IsNullOrWhiteSpace([string]$cfg.guest_mode)) {
        $guestMode = [string]$cfg.guest_mode
    }
    if ($cfg.PSObject.Properties['no_remediate']) {
        $noRemediate = [bool]$cfg.no_remediate
    }
    if ($cfg.PSObject.Properties['run_id'] -and $null -ne $cfg.run_id) {
        $runId = [string]$cfg.run_id
    }

    if ([string]::IsNullOrEmpty($zipPassword)) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = 'zip_password in sandbox_cfg.json is empty'
        throw $errorDetail
    }
    if ($guestMode -notin @('sandbox', 'proxmox')) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "unsupported guest_mode: $guestMode"
        throw $errorDetail
    }
    if ($engineProfile -notin @('static_only', 'with_av', 'full_offline')) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "unsupported engine_profile: $engineProfile"
        throw $errorDetail
    }
    if ($guestMode -eq 'sandbox' -and $engineProfile -in @('with_av', 'full_offline')) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "engine_profile=$engineProfile is not allowed in sandbox guest_mode"
        throw $errorDetail
    }
    if ($engineProfile -eq 'static_only' -and $noRemediate) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = 'no_remediate=true is incompatible with engine_profile=static_only'
        throw $errorDetail
    }
    if ($guestMode -eq 'proxmox' -and ($runId -cnotmatch '^[0-9a-f]{32}$')) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "invalid or missing run_id for proxmox guest_mode: $runId"
        throw $errorDetail
    }

    # Step 0: Run lab_guard.ps1 BEFORE creating sandbox.log in OutDir!
    $guardScript = Join-Path $InDir 'lab_guard.ps1'
    $manifestPath = Join-Path $InDir 'manifest.json'
    $guardOut = Join-Path $OutDir 'guard.json'

    $guardArgs = @{
        ManifestPath   = $manifestPath
        ManifestSha256 = $manifestSha
        OutputDir      = $OutDir
        JsonOut        = $guardOut
    }
    if ($guestMode -eq 'proxmox') {
        $guardArgs['ProxmoxGuest'] = $true
        if ($engineProfile -in @('with_av', 'full_offline')) {
            $guardArgs['ExpectDefenderRtpOff'] = $true
        } else {
            $guardArgs['SkipEicar'] = $true
        }
    } else {
        $guardArgs['SandboxGuest'] = $true
        $guardArgs['SkipEicar'] = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($GuardStatePath)) {
        $guardArgs['StatePath'] = $GuardStatePath
    }

    $guardRc = 1
    try {
        & $guardScript @guardArgs | Out-Null
        $guardRc = $LASTEXITCODE
    } catch {
        $guardRc = 1
    }

    Flush-LabLog

    $guardOk = $false
    if (Test-Path -LiteralPath $guardOut -PathType Leaf) {
        try {
            $gObj = Get-Content -LiteralPath $guardOut -Raw -Encoding UTF8 | ConvertFrom-Json
            $guardOk = ($gObj.ok -eq $true)
        } catch {
            $guardOk = $false
        }
    }
    $guardSwitchLabel = if ($guestMode -eq 'proxmox') { '-ProxmoxGuest' } else { '-SandboxGuest' }
    if ($guardRc -ne 0 -or -not $guardOk) {
        $status = 'guard_failed'
        $exitCode = 2
        $errorDetail = "lab_guard $guardSwitchLabel failed (rc=$guardRc, ok=$guardOk)"
        Write-LabLog "FAIL: $errorDetail"
        throw $errorDetail
    }
    Write-LabLog "Step 0 passed: lab_guard $guardSwitchLabel ok=true"

    # Resolve 7-Zip binary in MalazDir (7z.exe+7z.dll or 7za.exe)
    $sevenZipExe = ''
    $cand7z = Join-Path $MalazDir '7z.exe'
    $cand7zDll = Join-Path $MalazDir '7z.dll'
    $cand7za = Join-Path $MalazDir '7za.exe'
    if ((Test-Path -LiteralPath $cand7z -PathType Leaf) -and (Test-Path -LiteralPath $cand7zDll -PathType Leaf)) {
        $sevenZipExe = $cand7z
    } elseif (Test-Path -LiteralPath $cand7za -PathType Leaf) {
        $sevenZipExe = $cand7za
    } else {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "7-Zip binary (7z.exe+7z.dll or 7za.exe) missing in $MalazDir"
        throw $errorDetail
    }

    $malazExe = Join-Path $MalazDir 'Malaz.exe'
    if (-not (Test-Path -LiteralPath $malazExe -PathType Leaf)) {
        $status = 'eval_failed'
        $exitCode = 3
        $errorDetail = "Malaz.exe missing in $MalazDir"
        throw $errorDetail
    }

    # Load manifest.json & bad_zips_sha256.json
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $manifestByHash = @{}
    $maliciousEntries = New-Object System.Collections.ArrayList
    $benignEntries = New-Object System.Collections.ArrayList

    foreach ($entry in $manifest.files) {
        $eName = [string]$entry.name
        if ([string]::IsNullOrWhiteSpace($eName) -or $eName.Contains('/') -or $eName.Contains('\') -or $eName.Contains(':') -or $eName -eq '.' -or $eName -eq '..') {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "invalid manifest entry name: $eName"
            throw $errorDetail
        }
        $eHash = ([string]$entry.sha256).ToLowerInvariant()
        if ([string]$entry.label -eq 'malicious') {
            $manifestByHash[$eHash] = $entry
            [void]$maliciousEntries.Add($entry)
        } elseif ([string]$entry.label -eq 'benign') {
            [void]$benignEntries.Add($entry)
        }
    }

    $badZipsShaPath = Join-Path $InDir 'bad_zips_sha256.json'
    if (-not (Test-Path -LiteralPath $badZipsShaPath -PathType Leaf)) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = 'bad_zips_sha256.json missing'
        throw $errorDetail
    }
    $badZipsExpectedObj = Get-Content -LiteralPath $badZipsShaPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $badZipsExpected = @{}
    foreach ($prop in $badZipsExpectedObj.PSObject.Properties) {
        $badZipsExpected[$prop.Name] = ([string]$prop.Value).ToLowerInvariant()
    }

    # Step 1: Verify & extract staged malicious ZIPs
    $badZipsDir = Join-Path $InDir 'bad_zips'
    $workBadDir = Join-Path $WorkDir 'bad'
    $zipFiles = @()
    if (Test-Path -LiteralPath $badZipsDir -PathType Container) {
        $zipFiles = @(Get-ChildItem -LiteralPath $badZipsDir -File -Force | Sort-Object Name)
    }

    foreach ($zf in $zipFiles) {
        if (-not $badZipsExpected.ContainsKey($zf.Name)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "unlisted ZIP in bad_zips: $($zf.Name)"
            throw $errorDetail
        }
        $actualZipSha = (Get-FileHash -LiteralPath $zf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualZipSha -ne $badZipsExpected[$zf.Name]) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "ZIP SHA-256 mismatch for $($zf.Name)"
            throw $errorDetail
        }

        $preErr = Test-SevenZipPreExtract -SevenZipExe $sevenZipExe -ZipPath $zf.FullName -Password $zipPassword
        if ($preErr) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "pre-extract check failed for $($zf.Name): $preErr"
            throw $errorDetail
        }

        $tmpOne = Join-Path $TmpDir ("z_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmpOne -Force | Out-Null
        try {
            # NO -snld flag (strict default in 7-Zip 25.01+, avoids exit 7 in older versions)
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $sevenZipExe e -y -bd -aou "-p$zipPassword" "-o$tmpOne" -- $zf.FullName 2>&1 | Out-Null
                $extractRc = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($extractRc -ne 0) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "7z extract failed for $($zf.Name) (rc=$extractRc)"
                throw $errorDetail
            }

            $extractedItems = @(Get-ChildItem -LiteralPath $tmpOne -Force -Recurse)
            foreach ($item in $extractedItems) {
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $status = 'custody_failed'
                    $exitCode = 3
                    $errorDetail = "extracted reparse point rejected: $($item.Name)"
                    throw $errorDetail
                }
                if (-not $item.PSIsContainer) {
                    $parentNorm = [System.IO.Path]::GetFullPath($item.DirectoryName).TrimEnd('\')
                    $tmpNorm = [System.IO.Path]::GetFullPath($tmpOne).TrimEnd('\')
                    if ($parentNorm -ne $tmpNorm) {
                        $status = 'custody_failed'
                        $exitCode = 3
                        $errorDetail = "unexpected file inside extracted subfolder: $($item.FullName)"
                        throw $errorDetail
                    }
                    $fHash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                    if (-not $manifestByHash.ContainsKey($fHash)) {
                        $status = 'custody_failed'
                        $exitCode = 3
                        $errorDetail = "extracted file hash not in manifest: $fHash"
                        throw $errorDetail
                    }
                    $mEntry = $manifestByHash[$fHash]
                    $destFile = Join-Path $workBadDir ([string]$mEntry.name)
                    Move-Item -LiteralPath $item.FullName -Destination $destFile -Force
                    $samplesExtracted++
                }
            }
        } finally {
            if (Test-Path -LiteralPath $tmpOne) {
                Remove-Item -LiteralPath $tmpOne -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # Verify every expected ZIP was present
    foreach ($expZipName in $badZipsExpected.Keys) {
        $p = Join-Path $badZipsDir $expZipName
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "expected ZIP missing from bad_zips: $expZipName"
            throw $errorDetail
        }
    }

    # Chain-of-custody verification across ALL malicious & benign manifest entries
    $actualBadFiles = @(Get-ChildItem -LiteralPath $workBadDir -File -Force)
    if ($actualBadFiles.Count -ne $maliciousEntries.Count) {
        $hashMismatches++
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "malicious file count mismatch: actual=$($actualBadFiles.Count), expected=$($maliciousEntries.Count)"
        throw $errorDetail
    }
    foreach ($entry in $maliciousEntries) {
        $fp = Join-Path $workBadDir ([string]$entry.name)
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            $hashMismatches++
            continue
        }
        $h = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($h -ne ([string]$entry.sha256).ToLowerInvariant()) {
            $hashMismatches++
        }
    }
    $benignInDir = Join-Path $InDir 'benign'
    foreach ($entry in $benignEntries) {
        $fp = Join-Path $benignInDir ([string]$entry.name)
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            $hashMismatches++
            continue
        }
        $h = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($h -ne ([string]$entry.sha256).ToLowerInvariant()) {
            $hashMismatches++
        }
    }
    if ($hashMismatches -gt 0) {
        $status = 'custody_failed'
        $exitCode = 3
        $errorDetail = "chain-of-custody hash/existence mismatches: $hashMismatches"
        throw $errorDetail
    }
    Write-LabLog "Step 1 passed: custody verified (malicious=$($maliciousEntries.Count), benign=$($benignEntries.Count))"

    # Step 1b: Functional pre-flight isolation check (static_only / with_av)
    # or isolated staging of C:\LabExtras (full_offline).
    $runMalazExe = $malazExe
    $prevPathEnv = $env:PATH
    $pathModified = $false

    if ($engineProfile -in @('static_only', 'with_av')) {
        $runIsolationCheck = ($guestMode -eq 'proxmox' -and [string]::IsNullOrWhiteSpace($GuardStatePath)) -or $EnforceIsolationCheck
        if ($runIsolationCheck) {
            $dieCandidates = if ($DieCandidatesOverride.Count -gt 0) {
                $DieCandidatesOverride
            } else {
                @(
                    'C:\Program Files\Detect It Easy\diec.exe',
                    'C:\Program Files (x86)\Detect It Easy\diec.exe',
                    'C:\Program Files\DIE\diec.exe',
                    'C:\Tools\DIE\diec.exe'
                )
            }
            $iso = Test-OfflineExtrasIsolation -MalazBundleDir $MalazDir -DieCandidates $dieCandidates -LocalAppDataDirs @($origLocalAppData)
            $isolationPreflight = [ordered]@{
                die      = [bool]$iso.die
                yara_ext = [bool]$iso.yara_ext
                feeds    = [int]$iso.feeds
            }
            Write-LabLog ("Isolation pre-flight: die={0}, yara_ext={1}, feeds={2}" -f $iso.die.ToString().ToLowerInvariant(), $iso.yara_ext.ToString().ToLowerInvariant(), $iso.feeds)
            if ($iso.die -or $iso.yara_ext -or $iso.feeds -gt 0) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "isolation pre-flight failed ($($iso.detail))"
                throw $errorDetail
            }
        }
    } elseif ($engineProfile -eq 'full_offline') {
        if (-not (Test-Path -LiteralPath $LabExtrasDir -PathType Container)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "LabExtras directory missing: $LabExtrasDir"
            throw $errorDetail
        }
        $extrasDieDir = Join-Path $LabExtrasDir 'die'
        $extrasDieExe = Join-Path $extrasDieDir 'diec.exe'
        $extrasYaraDir = Join-Path $LabExtrasDir 'yara'
        $extrasYaraExt = Join-Path $extrasYaraDir 'external'
        $extrasYaraSig = Join-Path $extrasYaraDir 'signature_base'
        $extrasFeedsDir = Join-Path $LabExtrasDir 'feeds'
        $requiredFeeds = @('urls.sha256', 'domains.txt', 'netze.txt')

        foreach ($rpCheck in @($LabExtrasDir, $extrasDieDir, $extrasDieExe, $extrasYaraDir, $extrasYaraExt, $extrasYaraSig, $extrasFeedsDir)) {
            if ((Test-Path -LiteralPath $rpCheck) -and (Test-IsReparsePoint -Path $rpCheck)) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras path is a reparse point: $rpCheck"
                throw $errorDetail
            }
        }
        if (-not (Test-Path -LiteralPath $extrasDieDir -PathType Container) -or -not (Test-Path -LiteralPath $extrasDieExe -PathType Leaf)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "LabExtras missing die\diec.exe"
            throw $errorDetail
        }
        try {
            $allDieEntries = @(Get-ChildItem -LiteralPath $extrasDieDir -Force -Recurse -ErrorAction Stop)
        } catch {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "LabExtras DIE enumeration failed: $($_.Exception.Message)"
            throw $errorDetail
        }
        foreach ($de in $allDieEntries) {
            if (($de.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras DIE entry is a reparse point: $($de.FullName)"
                throw $errorDetail
            }
        }
        foreach ($reqYara in @($extrasYaraExt, $extrasYaraSig)) {
            if (-not (Test-Path -LiteralPath $reqYara -PathType Container)) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras missing YARA directory: $reqYara"
                throw $errorDetail
            }
            try {
                $allYaraEntries = @(Get-ChildItem -LiteralPath $reqYara -Force -Recurse -ErrorAction Stop)
            } catch {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras YARA enumeration failed ($reqYara): $($_.Exception.Message)"
                throw $errorDetail
            }
            foreach ($ye in $allYaraEntries) {
                if (($ye.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $status = 'custody_failed'
                    $exitCode = 3
                    $errorDetail = "LabExtras YARA entry is a reparse point: $($ye.FullName)"
                    throw $errorDetail
                }
            }
            $yFiles = @($allYaraEntries | Where-Object {
                -not $_.PSIsContainer -and ($_.Extension.ToLowerInvariant() -in @('.yarx', '.yarc', '.yar', '.yara'))
            })
            if ($yFiles.Count -eq 0) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras YARA directory empty: $reqYara"
                throw $errorDetail
            }
        }
        if (-not (Test-Path -LiteralPath $extrasFeedsDir -PathType Container)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "LabExtras missing feeds directory: $extrasFeedsDir"
            throw $errorDetail
        }
        if (Test-Path -LiteralPath (Join-Path $extrasFeedsDir 'blocklist.sha256')) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = 'forbidden blocklist.sha256 found in LabExtras feeds (hashlist must stay excluded)'
            throw $errorDetail
        }
        foreach ($feedName in $requiredFeeds) {
            $srcFeed = Join-Path $extrasFeedsDir $feedName
            if (-not (Test-Path -LiteralPath $srcFeed -PathType Leaf)) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras missing required feed file: $feedName"
                throw $errorDetail
            }
            if (Test-IsReparsePoint -Path $srcFeed) {
                $status = 'custody_failed'
                $exitCode = 3
                $errorDetail = "LabExtras feed file is a reparse point: $feedName"
                throw $errorDetail
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = 'LOCALAPPDATA is unset; cannot stage offline feeds'
            throw $errorDetail
        }

        # Stage writable copy of Malaz bundle from read-only ISO into WorkDir\malaz
        $workMalazDir = Join-Path $WorkDir 'malaz'
        $copiedFeeds = 0
        try {
            if (Test-Path -LiteralPath $workMalazDir) {
                Remove-Item -LiteralPath $workMalazDir -Recurse -Force
            }
            Copy-Item -LiteralPath $MalazDir -Destination $workMalazDir -Recurse -Force
            # Clear ReadOnly attributes copied from read-only ISO so overlays & cleanup cannot fail.
            Get-ChildItem -LiteralPath $workMalazDir -Force -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                if (($_.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
                    $_.Attributes = ($_.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly))
                }
            }

            $workYaraRoot = Join-Path $workMalazDir 'rules\yara'
            New-Item -ItemType Directory -Path $workYaraRoot -Force | Out-Null
            foreach ($pair in @(
                @{ Src = $extrasYaraExt; Dst = (Join-Path $workYaraRoot 'external') },
                @{ Src = $extrasYaraSig; Dst = (Join-Path $workYaraRoot 'signature_base') }
            )) {
                if (Test-Path -LiteralPath $pair.Dst) {
                    Remove-Item -LiteralPath $pair.Dst -Recurse -Force
                }
                Copy-Item -LiteralPath $pair.Src -Destination $pair.Dst -Recurse -Force
            }

            $localHashesDir = Join-Path $env:LOCALAPPDATA 'Malaz\hashes'
            New-Item -ItemType Directory -Path $localHashesDir -Force | Out-Null
            $forbiddenUserHash = Join-Path $localHashesDir 'blocklist.sha256'
            if (Test-Path -LiteralPath $forbiddenUserHash) {
                Remove-Item -LiteralPath $forbiddenUserHash -Force
            }
            foreach ($feedName in $requiredFeeds) {
                $srcFeed = Join-Path $extrasFeedsDir $feedName
                Copy-Item -LiteralPath $srcFeed -Destination (Join-Path $localHashesDir $feedName) -Force
                $copiedFeeds++
            }
        } catch {
            $status = 'custody_failed'
            $exitCode = 3
            $errorDetail = "full_offline staging failed: $($_.Exception.Message)"
            throw $errorDetail
        }

        $runMalazExe = Join-Path $workMalazDir 'Malaz.exe'
        if (-not (Test-Path -LiteralPath $runMalazExe -PathType Leaf)) {
            $status = 'eval_failed'
            $exitCode = 3
            $errorDetail = "Staged Malaz.exe missing in $workMalazDir"
            throw $errorDetail
        }
        $env:PATH = if ([string]::IsNullOrEmpty($prevPathEnv)) { $extrasDieDir } else { "$extrasDieDir;$prevPathEnv" }
        $pathModified = $true
        $extrasLoaded = [ordered]@{
            die                 = $true
            yara_external       = $true
            yara_signature_base = $true
            feeds               = $copiedFeeds
        }
        Write-LabLog "Step 1b passed: full_offline extras staged into $workMalazDir (die=true, yara_ext=true, yara_sigbase=true, feeds=$copiedFeeds)"
    }

    # Step 2: Run Malaz evaluation (static_only, with_av, or full_offline)
    $csvOut = Join-Path $OutDir 'results.csv'
    $jsonOut = Join-Path $OutDir 'eval.json'
    $evalArgs = @('--evaluate', $workBadDir, $benignInDir)
    if ($engineProfile -in @('with_av', 'full_offline')) {
        $evalArgs += '--with-av'
        if ($noRemediate) {
            $env:MALAZ_LAB_MODE = '1'
            $evalArgs += '--no-remediate'
        }
    } else {
        $evalArgs += '--static-only'
    }
    $evalArgs += @('--csv', $csvOut, '--json', $jsonOut)

    # Malaz.exe is built with --windows-console-mode=attach (PE GUI subsystem).
    # In Windows PowerShell 5.1, `& $guiExe` returns asynchronously without waiting.
    # Use System.Diagnostics.Process + WaitForExit() so both GUI-subsystem EXEs
    # (Malaz.exe) and console stubs (tests) always run synchronously with exact ExitCode.
    $quotedEvalArgs = ($evalArgs | ForEach-Object {
        $a = [string]$_
        if ($a -eq '' -or $a -match '[\s"]') {
            $escaped = ($a -replace '(\\*)\"', '$1$1\"') -replace '(\\+)\z', '$1$1'
            '"' + $escaped + '"'
        } else {
            $a
        }
    }) -join ' '
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $runMalazExe
    $psi.Arguments = $quotedEvalArgs
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    try {
        $malazProc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $malazProc) {
            $status = 'eval_failed'
            $exitCode = 3
            $errorDetail = "Failed to start Malaz.exe process"
            throw $errorDetail
        }
        try {
            $malazProc.WaitForExit()
            $evalRc = $malazProc.ExitCode
        } finally {
            $malazProc.Dispose()
        }
    } finally {
        if ($pathModified) {
            $env:PATH = $prevPathEnv
            $pathModified = $false
        }
    }
    if ($evalRc -ne 0) {
        $status = 'eval_failed'
        $exitCode = 3
        $errorDetail = "Malaz.exe --evaluate exited with code $evalRc"
        throw $errorDetail
    }
    if ((-not (Test-Path -LiteralPath $csvOut -PathType Leaf)) -or ((Get-Item -LiteralPath $csvOut).Length -le 0)) {
        $status = 'eval_failed'
        $exitCode = 3
        $errorDetail = "Malaz.exe exited 0 but did not produce non-empty results.csv"
        throw $errorDetail
    }

    # Read compact AV engine summary from eval.json (best-effort) so the Proxmox
    # controller does not need to fetch full eval.json over QGA by default.
    $avEngines = if ($engineProfile -eq 'static_only') { 'disabled' } else { 'unknown' }
    if (Test-Path -LiteralPath $jsonOut -PathType Leaf) {
        try {
            $evalObj = Get-Content -LiteralPath $jsonOut -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($evalObj.PSObject.Properties['mode'] -and $evalObj.mode -and $evalObj.mode.PSObject.Properties['av_engines'] -and $evalObj.mode.av_engines) {
                $avEngines = [string]$evalObj.mode.av_engines
            }
        } catch { }
    }
    if ($engineProfile -in @('with_av', 'full_offline')) {
        try {
            $mpKey = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Signature Updates'
            if (Test-Path -LiteralPath $mpKey) {
                $mpProps = Get-ItemProperty -LiteralPath $mpKey -ErrorAction SilentlyContinue
                if ($mpProps -and $mpProps.PSObject.Properties['AVSignatureVersion'] -and $mpProps.AVSignatureVersion) {
                    $defenderSigVersion = [string]$mpProps.AVSignatureVersion
                }
                if ($mpProps -and $mpProps.PSObject.Properties['SignaturesLastUpdated'] -and $mpProps.SignaturesLastUpdated) {
                    try {
                        $ftBytes = [byte[]]$mpProps.SignaturesLastUpdated
                        if ($ftBytes.Length -eq 8) {
                            $ft = [BitConverter]::ToInt64($ftBytes, 0)
                            $defenderSigDateUtc = [DateTime]::FromFileTimeUtc($ft).ToString('yyyy-MM-dd')
                        }
                    } catch { }
                }
            }
        } catch { }
        try {
            $clamDbDirs = @(
                (Join-Path $MalazDir 'clamav'),
                (Join-Path $MalazDir 'clamav\database'),
                'C:\ProgramData\clamav',
                'C:\Program Files\ClamAV\database'
            )
            $newestDb = $null
            foreach ($dbDir in $clamDbDirs) {
                if (Test-Path -LiteralPath $dbDir -PathType Container) {
                    $cands = @(Get-ChildItem -LiteralPath $dbDir -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.Extension -in @('.cvd', '.cld') } |
                        Sort-Object LastWriteTimeUtc -Descending)
                    if ($cands.Count -gt 0) {
                        if ($null -eq $newestDb -or $cands[0].LastWriteTimeUtc -gt $newestDb.LastWriteTimeUtc) {
                            $newestDb = $cands[0]
                        }
                    }
                }
            }
            if ($null -ne $newestDb) {
                $clamavSigDateUtc = $newestDb.LastWriteTimeUtc.ToString('yyyy-MM-dd')
                $clamavSigVersion = $newestDb.Name
            }
        } catch { }
    }
    Write-LabLog "Step 2 passed: Malaz.exe --evaluate succeeded (profile=$engineProfile, av_engines=$avEngines)"

    $status = 'ok'
    $exitCode = 0
} catch {
    if (-not $logActive) {
        Flush-LabLog
    }
    if (-not $errorDetail) {
        $errorDetail = $_.Exception.Message
    }
    Write-LabLog "ABORT ($status): $errorDetail"
} finally {
    if ($pathModified) {
        $env:PATH = $prevPathEnv
        $pathModified = $false
    }
    if (-not $logActive) {
        Flush-LabLog
    }
    $finishedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $outputSha256 = [ordered]@{}
    foreach ($outName in @('guard.json', 'results.csv', 'eval.json')) {
        $outFile = Join-Path $OutDir $outName
        if (Test-Path -LiteralPath $outFile -PathType Leaf) {
            try {
                $outputSha256[$outName] = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
            } catch { }
        }
    }
    $doneObj = [ordered]@{
        schema_version        = 1
        status                = $status
        engine_profile        = $engineProfile
        guest_mode            = $guestMode
        run_id                = $runId
        av_engines            = $avEngines
        defender_sig_version  = $defenderSigVersion
        defender_sig_date_utc = $defenderSigDateUtc
        clamav_sig_version    = $clamavSigVersion
        clamav_sig_date_utc   = $clamavSigDateUtc
        exit_code             = $exitCode
        manifest_sha256       = $manifestSha
        samples_extracted     = $samplesExtracted
        hash_mismatches       = $hashMismatches
        output_sha256         = $outputSha256
        started_utc           = $startedUtc
        finished_utc          = $finishedUtc
        error                 = $errorDetail
    }
    if ($null -ne $isolationPreflight) {
        $doneObj['isolation_preflight'] = $isolationPreflight
    }
    if ($null -ne $extrasLoaded) {
        $doneObj['extras_loaded'] = $extrasLoaded
    }
    $doneJson = $doneObj | ConvertTo-Json -Depth 6
    $doneTmp = Join-Path $OutDir 'DONE.json.tmp'
    $doneFinal = Join-Path $OutDir 'DONE.json'
    try {
        Write-Utf8NoBom -Path $doneTmp -Content $doneJson
        Move-Item -LiteralPath $doneTmp -Destination $doneFinal -Force
    } catch {
        Write-LabLog "Failed writing DONE.json: $($_.Exception.Message)"
    }
    if ($autoShutdown) {
        try { & shutdown.exe /s /t 2 /f | Out-Null } catch { }
    }
}

exit $exitCode
