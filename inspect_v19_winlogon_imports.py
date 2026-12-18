"""Offline Winlogon image imports for the preserved Windows 2000 install."""
from pathlib import Path
import json,sys,hashlib
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parent/'xp486-cpuid/tools/python'))
import pefile
file=root/'reports'/'xp-vs-w2k-sfc-20261013T023640Z'/'w2k-WINNT.1_SYSTEM32_WINLOGON.EXE'
data=file.read_bytes();pe=pefile.PE(data=data)
imports={x.dll.decode('ascii',errors='replace'): [(y.name.decode('ascii',errors='replace') if y.name else '#'+str(y.ordinal)) for y in x.imports] for x in pe.DIRECTORY_ENTRY_IMPORT}
report=dict(path=str(file),sha256=hashlib.sha256(data).hexdigest(),imports=imports,read_only=True)
print(json.dumps(report,indent=2))
