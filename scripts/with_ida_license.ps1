<#
Run a synchronous test block with the installed license for one IDA release.
Example: .\scripts\with_ida_license.ps1 -Version 9.3 -Run { python -m pytest -q tests/test_gui_exit.py }
Wait for child processes in the block. Do not mix releases while the block runs.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^9\.[0-5]$')]
    [string] $Version,
    [Parameter(Mandatory)]
    [scriptblock] $Run
)

$ErrorActionPreference = 'Stop'
$installation = Join-Path $env:ProgramFiles "IDA Professional $Version"
$source = Join-Path $installation 'idapro.hexlic'
$folder = Join-Path $env:APPDATA 'Hex-Rays\IDA Pro'
$primary = Join-Path $folder 'idapro.hexlic'
$backup = Join-Path $folder 'backup_idapro.hexlic.bak'

function Get-IdaLicenseDigest([string] $Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or $file.LinkType -or $file.Length -eq 0) {
        throw "Expected a nonempty regular file at $Path"
    }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

# Lock the actual profile. Independent test profiles use different files.
$profilePath = (Resolve-Path -LiteralPath $primary).Path.ToUpperInvariant()
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $key = [BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($profilePath)))
} finally {
    $hasher.Dispose()
}
$lock = [System.Threading.Mutex]::new($false, "Local\ida-auto-mcp-license-$key")
$locked = $false
try {
    try { $locked = $lock.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another IDA license selection is active.' }
    $original = Get-IdaLicenseDigest $primary
    $selected = Get-IdaLicenseDigest $source
    $attributes = (Get-Item -LiteralPath $primary -Force).Attributes
    if (!(Test-Path -LiteralPath $backup)) {
        [System.IO.File]::Copy($primary, $backup, $false)
    }
    if ((Get-IdaLicenseDigest $backup) -ne $original -or
        (Get-Item -LiteralPath $backup -Force).Attributes -ne $attributes) {
        throw 'The primary license and backup differ. No files were changed.'
    }

    $previousDir = $env:IDADIR
    try {
        if ($selected -ne $original) {
            Copy-Item -LiteralPath $source -Destination $primary -Force
            [System.IO.File]::SetAttributes($primary, $attributes)
        }
        if ((Get-IdaLicenseDigest $primary) -ne $selected) {
            throw 'Selected license verification failed.'
        }
        $env:IDADIR = $installation
        & $Run
    } finally {
        $env:IDADIR = $previousDir
        if ($selected -ne $original) {
            if ((Get-IdaLicenseDigest $primary) -notin @($original, $selected)) {
                throw 'Primary license changed outside this run. Preserving both files.'
            }
            if ((Get-IdaLicenseDigest $backup) -ne $original) {
                throw 'Backup changed during the test. Restore the original manually.'
            }
            Copy-Item -LiteralPath $backup -Destination $primary -Force
            [System.IO.File]::SetAttributes($primary, $attributes)
        }
        if ((Get-IdaLicenseDigest $primary) -ne $original -or
            (Get-Item -LiteralPath $primary -Force).Attributes -ne $attributes) {
            throw 'Original license verification failed.'
        }
    }
} finally {
    if ($locked) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
