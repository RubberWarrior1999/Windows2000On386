"""Read only Windows 2000 SYSTEM hive inspection for the Mendocino 0x7B."""
import ctypes as C
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIB = C.CDLL('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/lib/x86_64-linux-gnu/libhivex.so.0')

def bind(name, result, *arguments):
    fn = getattr(LIB, name)
    fn.restype = result
    fn.argtypes = list(arguments)
    return fn

open_hive = bind('hivex_open', C.c_void_p, C.c_char_p, C.c_int)
root = bind('hivex_root', C.c_size_t, C.c_void_p)
child = bind('hivex_node_get_child', C.c_size_t, C.c_void_p, C.c_size_t, C.c_char_p)
value = bind('hivex_node_get_value', C.c_size_t, C.c_void_p, C.c_size_t, C.c_char_p)
value_data = bind('hivex_value_value', C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_int), C.POINTER(C.c_size_t))
close_hive = bind('hivex_close', C.c_int, C.c_void_p)
LIBC = C.CDLL(None)
LIBC.free.argtypes = [C.c_void_p]

def read(hive, path, name):
    node = root(hive)
    for part in path.split('\\'):
        node = child(hive, node, part.encode('ascii'))
        if not node:
            return None
    entry = value(hive, node, name.encode('ascii'))
    if not entry:
        return None
    kind, length = C.c_int(), C.c_size_t()
    ptr = value_data(hive, entry, C.byref(kind), C.byref(length))
    if not ptr:
        return None
    data = C.string_at(ptr, length.value)
    LIBC.free(ptr)
    if kind.value == 4:
        return int.from_bytes(data, 'little')
    if kind.value in (1, 2):
        return data.decode('utf-16le', 'replace').rstrip('\0')
    return {'type': kind.value, 'hex': data.hex()}

if __name__ == '__main__':
    hive = open_hive(str(HERE / 'SYSTEM.live').encode(), 0)
    assert hive, 'Failed to open SYSTEM hive'
    out = {'select': {}, 'services': {}, 'critical_devices': {}}
    try:
        for field in ('Current', 'Default', 'LastKnownGood', 'Failed'):
            out['select'][field] = read(hive, 'Select', field)
        for control_set in ('ControlSet001', 'ControlSet002'):
            out['services'][control_set] = {}
            for service in ('atapi', 'pciide', 'intelide', 'pciidex', 'disk', 'partmgr'):
                base = f'{control_set}\\Services\\{service}'
                out['services'][control_set][service] = {field: read(hive, base, field)
                    for field in ('Start', 'Type', 'ErrorControl', 'Group', 'ImagePath')}
            out['critical_devices'][control_set] = {}
            for device in ('pci#ven_8086&dev_7111', 'pci#ven_8086&dev_2411',
                           'pci#cc_0101', 'primary_ide_channel', 'secondary_ide_channel',
                           '*pnp0600'):
                base = f'{control_set}\\Control\\CriticalDeviceDatabase\\{device}'
                out['critical_devices'][control_set][device] = {
                    field: read(hive, base, field) for field in ('Service', 'ClassGUID')}
    finally:
        close_hive(hive)
    (HERE / 'hive-readback.json').write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps(out, indent=2))
