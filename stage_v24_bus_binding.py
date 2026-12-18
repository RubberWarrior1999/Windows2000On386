"""Prepare a minimal, reversible root PCI binding test from offline v24."""
from pathlib import Path
import json, sys, shutil, hashlib
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v18 import stopped

OUT = ROOT / 'installer-v21/v24-bus-binding-20261014T0351Z'
DISK = ROOT / 'vm/windows2000-386-v24/windows2000-v24-2gb.img'
stopped()
OUT.mkdir(exist_ok=False)
fs = FAT16(DISK)
try: raw = fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
finally: fs.close()
(OUT/'SYSTEM.before').write_bytes(raw)
(OUT/'SYSTEM.patched').write_bytes(raw)
h = Hive(raw)
changes=[]
for cs in ('ControlSet001','ControlSet002'):
    key=cs+r'\Control\CriticalDeviceDatabase\*pnp0a03'
    try:
        h.key(key)
        raise AssertionError('Expected the root PCI binding to be missing')
    except (KeyError,StopIteration): pass
    for name,value in [('Service','PCI'),('ClassGUID','{4D36E97D-E325-11CE-BFC1-08002BE10318}')]:
        changes.append({'key':key,'name':name,'type':1,'value':value})
plan={'source_system_sha256':hashlib.sha256(raw).hexdigest(),'changes':changes,
      'reason':'PCI root bus binding absent; loaded PCI driver has no device objects at STOP 7B',
      'disk':str(DISK),'source_v23_not_modified':True}
(OUT/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
print(json.dumps({'stage':str(OUT),'changes':len(changes),'source_sha256':plan['source_system_sha256']}))
