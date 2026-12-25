"""Exercise the Windows launcher against a private, synthetic directory tree."""

import os
from pathlib import Path
import shutil
import stat
import subprocess

import pytest

PWSH = shutil.which("pwsh") or shutil.which("powershell")
pytestmark = pytest.mark.skipif(os.name != "nt" or not PWSH, reason="Windows PowerShell required")
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "with_ida_license.ps1"


def test_release_license_roundtrip(tmp_path):
    profile = tmp_path / "home" / "Hex-Rays" / "IDA Pro"
    version = tmp_path / "apps" / "IDA Professional 9.3"
    profile.mkdir(parents=True)
    version.mkdir(parents=True)
    primary = profile / "idapro.hexlic"
    backup = profile / "backup_idapro.hexlic.bak"
    primary.write_bytes(b"fixture-original")
    primary.chmod(stat.S_IREAD)
    alternate = version / "idapro.hexlic"
    alternate.write_bytes(b"fixture-selected")
    code = r"""
$ErrorActionPreference = 'Stop'
$env:APPDATA = Join-Path $env:FIXTURE 'home'
$env:ProgramFiles = Join-Path $env:FIXTURE 'apps'
$env:IDADIR = 'outside-test'
$testFile = Join-Path $env:APPDATA 'Hex-Rays\IDA Pro\idapro.hexlic'
$check = {
    if ((Get-Content -LiteralPath $testFile -Raw) -ne 'fixture-selected') { throw 'selection' }
    if ($env:IDADIR -ne (Join-Path $env:ProgramFiles 'IDA Professional 9.3')) { throw 'directory' }
}
& $env:TEST_SCRIPT -Version 9.3 -Run $check
if ($env:IDADIR -ne 'outside-test') { throw 'environment leaked' }
try {
    & $env:TEST_SCRIPT -Version 9.3 -Run { & $check; throw 'fixture failure' }
    throw 'failure swallowed'
} catch {
    if ($_.Exception.Message -ne 'fixture failure') { throw }
}
if ($env:IDADIR -ne 'outside-test') { throw 'environment leaked on error' }
exit 0
"""
    env = dict(os.environ, FIXTURE=str(tmp_path), TEST_SCRIPT=str(SCRIPT))

    def run(script):
        return subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-Command", script],
            env=env,
            capture_output=True,
            timeout=30,
        )

    result = run(code)
    assert result.returncode == 0, result.stderr
    assert primary.read_bytes() == backup.read_bytes() == b"fixture-original"
    assert not primary.stat().st_mode & stat.S_IWRITE
    assert alternate.read_bytes() == b"fixture-selected"
    backup.chmod(stat.S_IWRITE)
    backup.write_bytes(b"different")
    result = run(code)
    assert result.returncode != 0 and b"primary license and backup differ" in result.stderr
    assert backup.read_bytes() == b"different" and primary.read_bytes() == b"fixture-original"
    primary.chmod(stat.S_IWRITE)
