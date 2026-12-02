#!/usr/bin/env python3
"""Create a shareable ZIP containing exactly one Windows setup executable."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import hashlib
import sys

root = Path(__file__).resolve().parent
exe = root / 'release' / 'static_analyzer_Setup.exe'
if not exe.is_file():
    raise SystemExit('ERROR: Compiled installer missing: ' + str(exe))
if exe.stat().st_size < 1024 or exe.read_bytes()[:2] != b'MZ':
    raise SystemExit('ERROR: Installer is not a valid PE/MZ executable.')
output_dir = root / 'FINAL_RELEASE'
output_dir.mkdir(exist_ok=True)
output = output_dir / 'static_analyzer_Windows.zip'
with ZipFile(output, 'w', ZIP_DEFLATED, compresslevel=9) as z:
    z.write(exe, arcname='static_analyzer_Setup.exe')
with ZipFile(output, 'r') as z:
    assert z.namelist() == ['static_analyzer_Setup.exe']
    assert z.testzip() is None
# The final distribution ZIP must have only the installer, not a builder, README, source, or dist folder.
print('SUCCESS: ' + str(output))
print('ZIP members: 1 (static_analyzer_Setup.exe)')
print('Installer SHA-256: ' + hashlib.sha256(exe.read_bytes()).hexdigest())
