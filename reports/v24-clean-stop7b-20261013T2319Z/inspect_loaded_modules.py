"""Read the stopped v24 RAM and list modules from PsLoadedModuleList."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
from analyze_stop7b_ram import read


def dword(address):
    return struct.unpack('<I', read(address, 4))[0]


def name(address):
    length, maximum, pointer = struct.unpack('<HHI', read(address, 8))
    if not 0 < length <= maximum <= 1024 or not pointer:
        return None
    return read(pointer, length).decode('utf-16le', 'replace')


# The installed v19 kernel's list head is at kernel RVA 0x815c0, the same
# address used by the audited dispatch shim. Check the back link before walking.
head = 0x80400000 + 0x815c0
entry = dword(head)
assert dword(entry + 4) == head, 'List head is not initialized'
modules = []
seen = set()
while entry != head:
    if entry in seen or len(modules) > 256:
        raise RuntimeError(f'Broken/cyclic module list at {entry:#x}')
    seen.add(entry)
    modules.append({'name': name(entry + 0x2c), 'full_name': name(entry + 0x24),
                    'base': hex(dword(entry + 0x18)), 'size': hex(dword(entry + 0x20)),
                    'list_entry': hex(entry)})
    entry = dword(entry)
result = {'ps_loaded_module_list': hex(head), 'module_count': len(modules), 'modules': modules}
(HERE / 'loaded-modules.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'head': result['ps_loaded_module_list'], 'module_count': len(modules),
                  'modules': [m['name'] for m in modules]}, indent=2))
