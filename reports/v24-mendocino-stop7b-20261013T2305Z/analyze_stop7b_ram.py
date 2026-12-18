"""Decode captured 0x7B parameter 1 from an offline, read-only RAM snapshot."""
from pathlib import Path
import json
import struct

HERE = Path(__file__).resolve().parent
import zipfile
ram = (HERE / 'guest-ram.bin').read_bytes() if (HERE / 'guest-ram.bin').exists() else zipfile.ZipFile(HERE / 'guest-ram.zip').read('guest-ram.bin')
pd = 0x30000

def u32(offset):
    if offset < 0 or offset + 4 > len(ram):
        raise ValueError(hex(offset))
    return struct.unpack_from('<I', ram, offset)[0]

def phys(virtual):
    pde = u32(pd + 4 * (virtual >> 22))
    if not pde & 1:
        return None
    if pde & 0x80:
        return (pde & 0xffc00000) + (virtual & 0x3fffff)
    pte = u32((pde & 0xfffff000) + 4 * ((virtual >> 12) & 1023))
    return (pte & 0xfffff000) + (virtual & 4095) if pte & 1 else None

def read(virtual, length):
    result = bytearray()
    while length:
        physical = phys(virtual)
        if physical is None or physical >= len(ram):
            raise ValueError(f'unmapped virtual address {virtual:#x}')
        step = min(length, 4096 - (virtual & 4095))
        result += ram[physical:physical + step]
        virtual += step
        length -= step
    return bytes(result)

if __name__ == '__main__':
    address = 0xf741b84c
    result = {'page_directory': hex(pd), 'parameter1': hex(address),
              'stop_pc': '0x803a5b8d', 'stop_pc_bytes': read(0x803a5b8d, 8).hex(),
              'stack_at_esp': read(0xf741b34c, 96).hex(),
              'parameter1_bytes': read(address, 16).hex()}
    first = struct.unpack_from('<H', read(address, 2))[0]
    if first == 3:
        result['parameter1_type'] = 'DEVICE_OBJECT'
    elif first % 2 == 0 and first <= 512:
        length, maximum, buffer = struct.unpack('<HHI', read(address, 8))
        result['parameter1_type'] = 'UNICODE_STRING'
        result['unicode_length'] = length
        result['unicode_maximum'] = maximum
        result['unicode_buffer'] = hex(buffer)
        if length and length <= maximum and length <= 512:
            result['unicode_value'] = read(buffer, length).decode('utf-16le', 'replace')
    else:
        result['parameter1_type'] = 'unknown'
    names = set()
    marker = '\\ArcName\\'.encode('utf-16le')
    at = 0
    while True:
        at = ram.find(marker, at)
        if at < 0:
            break
        raw = ram[at:at + 240]
        for end in range(0, len(raw) - 1, 2):
            if raw[end:end + 2] == b'\0\0':
                raw = raw[:end]
                break
        decoded = raw.decode('utf-16le', 'replace')
        if decoded.startswith('\\ArcName\\') and all(32 <= ord(c) < 127 for c in decoded):
            names.add(decoded)
        at += 2
    result['arc_names_in_ram'] = sorted(names)
    (HERE / 'ram-analysis.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
