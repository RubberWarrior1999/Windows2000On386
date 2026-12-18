"""Prepare only the Microsoft PCI ISA/EISA bridge boot bindings."""
from pathlib import Path
import sys,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v18 import stopped
OUT=ROOT/'installer-v21/v24-isa-binding-20261014T0410Z'
DISK=ROOT/'vm/windows2000-386-v24/windows2000-v24-2gb.img'
stopped();OUT.mkdir(exist_ok=False)
fs=FAT16(DISK)
try:raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
finally:fs.close()
h=Hive(raw)
assert h.values(h.key(r'ControlSet001\Control\CriticalDeviceDatabase\*pnp0a03'))['Service']['value']=='PCI'
txt=(ROOT/'installer-v24/TXTSETUP.SIF').read_text(encoding='cp1252')
changes=[]
for ident in ('0601','0602'):
    assert f'PCI\\CC_{ident} = "isapnp"' in txt
    for cs in ('ControlSet001','ControlSet002'):
        key=cs+r'\Control\CriticalDeviceDatabase\pci#cc_'+ident
        try:h.key(key);raise AssertionError('Binding already exists')
        except (KeyError,StopIteration):pass
        for name,value in [('Service','isapnp'),('ClassGUID','{4D36E97D-E325-11CE-BFC1-08002BE10318}')]:
            changes.append({'key':key,'name':name,'type':1,'value':value})
for name in ('SYSTEM.before','SYSTEM.patched'):(OUT/name).write_bytes(raw)
plan={'disk':str(DISK),'source_system_sha256':hashlib.sha256(raw).hexdigest(),
      'changes':changes,'reason':'PCI ISA bridge DEV_7110 has no service; keyboard and InPort nodes lack resources',
      'mapping_source':'Unmodified Microsoft HardwareIdsDatabase in TXTSETUP.SIF'}
(OUT/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
print(json.dumps({'stage':str(OUT),'changes':len(changes),'before':plan['source_system_sha256']}))
