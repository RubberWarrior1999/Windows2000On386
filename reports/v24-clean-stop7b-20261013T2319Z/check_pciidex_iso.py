"""Read-only inventory of the v24 ISO's PCI IDE payloads and Setup entries."""
from pathlib import Path
import hashlib
import io
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT.parent / 'xp486-cpuid/tools/python'))
import pycdlib

iso = ROOT.parent / 'Windows 2000 - 386 installer v24 experimental.iso'
cd = pycdlib.PyCdlib()
cd.open(str(iso))
try:
    paths = []
    for parent, _, files in cd.walk(iso_path='/'):
        for filename in files:
            if any(x in filename.upper() for x in ('PCIIDEX', 'PCIIDE', 'INTELIDE', 'ATAPI')):
                paths.append(parent.rstrip('/') + '/' + filename)
    payloads = []
    for path in paths:
        buffer = io.BytesIO()
        cd.get_file_from_iso_fp(buffer, iso_path=path)
        raw = buffer.getvalue()
        payloads.append({'iso_path': path, 'bytes': len(raw),
                         'sha256': hashlib.sha256(raw).hexdigest(),
                         'header_hex': raw[:12].hex()})
    text = io.BytesIO()
    cd.get_file_from_iso_fp(text, iso_path='/I386/TXTSETUP.SIF')
    setup_lines = [line.strip() for line in text.getvalue().decode('latin1').splitlines()
                   if any(line.lower().lstrip().startswith(x) for x in ('pciidex.sys', 'pciide.sys', 'intelide.sys', 'atapi.sys'))]
finally:
    cd.close()
report = {'iso': str(iso), 'payloads': payloads, 'txtsetup_lines': setup_lines}
(Path(__file__).resolve().parent / 'pciidex-iso.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
