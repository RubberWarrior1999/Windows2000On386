"""Read-only driver/device objects from the preserved STOP 7B RAM."""
from pathlib import Path
import struct, json
from analyze_stop7b_ram import ram, read, phys

HERE = Path(__file__).resolve().parent
modules = json.loads((HERE / 'loaded-modules.json').read_text())['modules']
bases = {int(m['base'], 16): m['name'] for m in modules}

def u32(at): return struct.unpack('<I', read(at, 4))[0]
def us(at):
    n, maximum, ptr = struct.unpack('<HHI', read(at, 8))
    assert n <= maximum <= 1024 and n % 2 == 0
    return read(ptr, n).decode('utf-16le') if n else ''

drivers = []
at = 0
while True:
    at = ram.find(b'\x04\x00\xa8\x00', at)
    if at < 0: break
    pos = at
    at += 4
    if pos % 4 or pos + 0xa8 > len(ram): continue
    start = struct.unpack_from('<I', ram, pos + 0xc)[0]
    if start not in bases: continue
    try:
        n, maximum, ptr = struct.unpack_from('<HHI', ram, pos + 0x1c)
        if not 0 < n <= maximum <= 1024 or n % 2: continue
        name = read(ptr, n).decode('utf-16le')
        if not name.lower().startswith('\\driver\\'): continue
        first = struct.unpack_from('<I', ram, pos + 4)[0]
        devices, seen = [], set()
        device = first
        while device:
            assert device not in seen and len(seen) < 128
            seen.add(device)
            typ, size = struct.unpack('<HH', read(device, 4))
            assert typ == 3 and 0xb8 <= size < 0x1000
            driver = u32(device + 8)
            assert phys(driver) == pos
            devices.append({'address': hex(device), 'size': size,
                            'flags': hex(u32(device + 0x1c)),
                            'device_type': hex(u32(device + 0x2c)),
                            'extension': hex(u32(device + 0x28)),
                            'attached': hex(u32(device + 0x10)),
                            'object_extension': hex(u32(device + 0xb0))})
            device = u32(device + 0xc)
        drivers.append({'name': name, 'module': bases[start],
                        'physical': hex(pos), 'devices': devices,
                        'first_device': hex(first)})
    except (ValueError, AssertionError, UnicodeError, struct.error):
        continue
out = {'drivers': sorted(drivers, key=lambda x: x['name'].lower())}
(HERE / 'driver-devices.json').write_text(json.dumps(out, indent=2) + '\n')
print(json.dumps(out, indent=2))
