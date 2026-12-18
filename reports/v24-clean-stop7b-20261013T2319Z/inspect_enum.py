"""Read-only PCI/mouse/root enumeration and HAL registry state."""
from pathlib import Path
import sys, json, hashlib
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
fs = FAT16(ROOT / 'vm/windows2000-386-v24/windows2000-v24-2gb.img')
raw = fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
h = Hive(raw)
def tree(path, depth=3):
    try: off = h.key(path)
    except (KeyError, StopIteration): return None
    def visit(off, depth):
        out = {'values': {k: v['value'] for k,v in h.values(off).items()}}
        at = h.cell(off)
        if depth and h.u32(at+0x14):
            out['children'] = {h.name(c): visit(c, depth-1) for c in h.index(h.u32(at+0x1c))}
        return out
    return visit(off, depth)
out = {'system_sha256': hashlib.sha256(raw).hexdigest(), 'paths': {}}
for suffix in (r'Enum\Root', r'Enum\PCI', r'Control\PnP', r'Services\PCI',
               r'Services\atapi', r'Services\inport', r'Services\mouclass',
               r'Services\i8042prt', r'Services\sermouse'):
    path = 'ControlSet001\\' + suffix
    out['paths'][path] = tree(path)
out['boot_ini'] = fs.content('/BOOT.INI').decode('ascii')
out['bootlog_files'] = [p for p in fs.files if 'NTBTLOG' in p]
fs.close()
(Path(__file__).resolve().parent / 'enum-state.json').write_text(json.dumps(out, indent=2)+'\n')
print(json.dumps(out, indent=2))
