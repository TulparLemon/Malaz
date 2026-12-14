#requires -Version 5.1
<#
.SYNOPSIS
  Unprivileged Proxmox guest bootstrapper baked into clean-baseline (Spec 018 §3.1.2).

.DESCRIPTION
  Installed read-only (SYSTEM-owned) at C:\malaz_lab\launch.ps1 inside the
  air-gapped Windows 11 analyzer VM and triggered by Scheduled Task
  'MalazLabRun' (LogonType=S4U, RunLevel=Limited, user 'labrunner').

  Dynamically locates the single CD-ROM volume labeled 'MALAZLAB' (no hardcoded
  D:\ drive letter), verifies input_ro\sandbox_inner.ps1, and invokes it. If
  early startup fails before sandbox_inner.ps1 can run, writes an atomic
  DONE.json (status='error') so run_lab_proxmox.py fails fast instead of
  waiting for the 25-minute timeout.
#>
[CmdletBinding()]
param(
    [string]$VolumeLabel = "MALAZLAB",
    [string]$OutDir      = "C:\lab_out",
    [string]$WorkDir     = "C:\sandbox_work",
    [string]$TmpDir      = "C:\sandbox_tmp",
    [string]$OverrideRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-BootstrapFailure {
    param([string]$Reason)
    try {
        if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
            New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
        }
        $now = (Get-Date).ToUniversalTime().ToString('o')
        $obj = [ordered]@{
            schema_version = 1
            status         = 'error'
            engine_profile = 'unknown'
            guest_mode     = 'proxmox'
            run_id         = ''
            exit_code      = 1
            manifest_sha256 = ''
            output_sha256  = [ordered]@{}
            started_utc    = $now
            finished_utc   = $now
            error          = $Reason
        }
        $json = $obj | ConvertTo-Json -Depth 5
        $enc = New-Object System.Text.UTF8Encoding($false)
        $tmp = Join-Path $OutDir 'DONE.json.tmp'
        $dst = Join-Path $OutDir 'DONE.json'
        [System.IO.File]::WriteAllText($tmp, $json, $enc)
        Move-Item -LiteralPath $tmp -Destination $dst -Force
    } catch { }
}

try {
    $isoRoot = ''
    if (-not [string]::IsNullOrWhiteSpace($OverrideRoot)) {
        $isoRoot = $OverrideRoot
    } else {
        $vols = @([System.IO.DriveInfo]::GetDrives() |
            Where-Object {
                $_.DriveType -eq [System.IO.DriveType]::CDRom -and
                $_.IsReady -and
                $_.VolumeLabel -eq $VolumeLabel
            })
        if ($vols.Count -ne 1) {
            throw "Expected exactly 1 CD-ROM volume labeled '$VolumeLabel', found $($vols.Count)"
        }
        $isoRoot = $vols[0].Name.TrimEnd('\')
    }

    $inDir = Join-Path $isoRoot 'input_ro'
    $malazDir = Join-Path $isoRoot 'malaz'
    $inner = Join-Path $inDir 'sandbox_inner.ps1'

    if (-not (Test-Path -LiteralPath $inner -PathType Leaf)) {
        throw "sandbox_inner.ps1 not found on ISO: $inner"
    }

    if (-not (Test-Path -LiteralPath $TmpDir -PathType Container)) {
        New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
    }
    $env:TEMP = $TmpDir
    $env:TMP = $TmpDir

    & $inner `
        -InDir $inDir `
        -MalazDir $malazDir `
        -OutDir $OutDir `
        -WorkDir $WorkDir `
        -TmpDir $TmpDir
    exit $LASTEXITCODE
} catch {
    Write-BootstrapFailure -Reason "bootstrap_failed: $($_.Exception.Message)"
    exit 1
}
