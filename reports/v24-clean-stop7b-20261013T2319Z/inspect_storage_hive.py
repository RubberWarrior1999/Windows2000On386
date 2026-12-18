"""Read-only inspection of boot storage services and critical PCI IDE binding."""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive

fs = FAT16(ROOT / 'vm/windows2000-386-v24/windows2000-v24-2gb.img')
try:
    hive = Hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM'))
finally:
    fs.close()


def values(path, names):
    try:
        v = hive.values(hive.key(path))
    except (KeyError, StopIteration):
        return None
    return {name: v[name]['value'] if name in v else None for name in names}


out = {'select': values('Select', ('Current', 'Default', 'LastKnownGood')), 'control_sets': {}}
for cs in ('ControlSet001', 'ControlSet002'):
    cdd = cs + r'\Control\CriticalDeviceDatabase'
    node = hive.key(cdd)
    at = hive.cell(node)
    entries = list(hive.index(hive.u32(at + 0x1c)))
    matches = {}
    for off in entries:
        name = hive.name(off)
        low = name.lower()
        if ('pci#ven_1106' in low or low.startswith('pci#cc_0101') or
                low.startswith('primary_ide_channel') or low.startswith('secondary_ide_channel')):
            matches[name] = values(cdd + '\\' + name, ('Service', 'ClassGUID'))
    services = {}
    for service in ('PCI', 'atapi', 'pciide', 'intelide', 'disk', 'partmgr'):
        services[service] = values(cs + '\\Services\\' + service,
                                   ('Start', 'Type', 'Group', 'ImagePath', 'ErrorControl'))
    out['control_sets'][cs] = {'critical_devices': matches, 'services': services}

target = Path(__file__).resolve().parent / 'storage-hive.json'
target.write_text(json.dumps(out, indent=2) + '\n')
print(json.dumps(out, indent=2))
