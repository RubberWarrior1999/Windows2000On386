"""Prepare exact Microsoft serial mouse PnP bindings for a controlled test."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v18 import stopped
OUT=R/'installer-v21/v24-serial-binding-20261014T0437Z'
disk=R/'vm/windows2000-386-v24/windows2000-v24-2gb.img'
stopped();OUT.mkdir(exist_ok=False)
fs=FAT16(disk)
try:
    raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
    inf=fs.content('/WINNT.1/INF/MSMOUSE.INF').decode('cp1252')
    driver=fs.content('/WINNT.1/SYSTEM32/DRIVERS/SERMOUSE.SYS')
finally:fs.close()
assert hashlib.sha256(driver).hexdigest()=='57a81a37bdb920ae33b1a149f0214da0f5f142381d94f6c6f0bbb12bc580179b'
assert 'AddService = sermouse, 0x00000002' in inf
h=Hive(raw);changes=[]
for ident in ('*pnp0f01','serial_mouse'):
    for cs in ('ControlSet001','ControlSet002'):
        key='\\'.join((cs,'Control','CriticalDeviceDatabase',ident))
        try:h.key(key);raise AssertionError('Binding already exists')
        except (KeyError,StopIteration):pass
        for name,value in [('Service','sermouse'),('ClassGUID','{4D36E96F-E325-11CE-BFC1-08002BE10318}')]:
            changes.append({'key':key,'name':name,'type':1,'value':value})
for name in ('SYSTEM.before','SYSTEM.patched'):(OUT/name).write_bytes(raw)
plan={'source_system_sha256':hashlib.sha256(raw).hexdigest(),'disk':str(disk),'changes':changes,
      'reason':'SERENUM detected a Microsoft serial mouse but its new instance has no Service or ClassGUID',
      'scope':'Microsoft/standard serial mouse only; UART executable is unchanged'}
(OUT/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
print(json.dumps({'stage':str(OUT),'changes':len(changes)}))
