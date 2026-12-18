import hashlib,json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;pefile=dependency('pefile');manifest=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text())
print('v41 expected original',manifest['config']['sha'],'shim',hex(manifest['shim_rva']),'stats',hex(manifest['stats_rva']))
paths=[R/'expanded/ntoskrnl.exe',R/'source/ntoskrnl.exe',R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe']
for path in paths:
    if not path.exists():continue
    raw=path.read_bytes();pe=pefile.PE(data=raw,fast_load=True);print('IMAGE',path,hashlib.sha256(raw).hexdigest())
    for section in pe.sections:print(section.Name.decode(errors='replace'),hex(section.VirtualAddress),hex(section.Misc_VirtualSize),hex(section.PointerToRawData),hex(section.SizeOfRawData),hex(section.Characteristics))
print('overlay fields',manifest.get('overlay_policy'),manifest.get('scope'))
