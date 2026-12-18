"""Rebuild the recovery CAB with the final UP/MP kernels; preserve all other members.

Only reads the source ISO and kernels. All generated files stay in a new work
directory. Does not touch any VM image or modify the input ISO.
"""
from pathlib import Path, PureWindowsPath
import hashlib
import json
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'xp486-cpuid/tools/python'))
import pycdlib

ORIGINAL_SP4_SHA256 = '79bf8f1666e13942abd82a62d6b6522225e99582d87af3c7f0d4f5908875112d'
KERNEL_NAMES = ('ntoskrnl.exe', 'ntkrnlmp.exe')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def members(data):
    """Read the CAB file table before letting expand.exe extract flat members."""
    if data[:4] != b'MSCF' or len(data) < 36:
        raise ValueError('Not a CAB')
    size, table, count = (struct.unpack_from('<I', data, 8)[0],
                          struct.unpack_from('<I', data, 16)[0],
                          struct.unpack_from('<H', data, 28)[0])
    if size != len(data) or table < 36 or not count:
        raise ValueError('Invalid CAB bounds')
    result, seen = [], set()
    for _ in range(count):
        if table + 16 >= size:
            raise ValueError('Truncated CAB file entry')
        length = struct.unpack_from('<I', data, table)[0]
        attributes = struct.unpack_from('<H', data, table + 14)[0]
        end = data.find(b'\0', table + 16)
        if end == -1:
            raise ValueError('Unterminated CAB filename')
        name = data[table + 16:end].decode('utf-8' if attributes & 0x80 else 'cp1252')
        if (not name or PureWindowsPath(name).name != name or name in ('.', '..')
                or any(c in name for c in '/\\:"\r\n') or name.casefold() in seen):
            raise ValueError('Unsafe or duplicate CAB member: ' + repr(name))
        seen.add(name.casefold())
        result.append(dict(name=name, size=length))
        table = end + 1
    if not set(KERNEL_NAMES).issubset(seen):
        raise ValueError('SP4.CAB must contain both kernels')
    return result


def invoke(args):
    completed = subprocess.run(args, capture_output=True, timeout=180)
    if completed.returncode:
        raise RuntimeError(str(args[0]) + ' failed: ' +
                           (completed.stdout + completed.stderr).decode('cp1252', errors='replace'))


def verify_members(directory, expected):
    actual = {p.name.casefold(): p for p in directory.iterdir() if p.is_file()}
    if set(actual) != set(expected) or any(p.is_dir() for p in directory.iterdir()):
        raise ValueError('CAB member inventory changed')
    for name, entry in expected.items():
        if actual[name].stat().st_size != entry['size'] or digest(actual[name]) != entry['sha256']:
            raise ValueError('CAB member bytes changed: ' + name)


def rebuild(source_iso, kernel_dir, work_dir):
    source_iso, kernel_dir, work_dir = map(Path, (source_iso, kernel_dir, work_dir))
    kernel_hashes = {name: digest(kernel_dir / name) for name in KERNEL_NAMES}
    work_dir.mkdir(parents=False, exist_ok=False)
    original, rebuilt, verified = [work_dir / name for name in ('original', 'rebuilt', 'verified')]
    for directory in (original, rebuilt, verified):
        directory.mkdir()
    cab = work_dir / 'source-SP4.CAB'
    cd = pycdlib.PyCdlib()
    cd.open(str(source_iso))
    try:
        with cab.open('xb') as stream:
            cd.get_file_from_iso_fp(stream, iso_path='/I386/SP4.CAB')
    finally:
        cd.close()
    if digest(cab) != ORIGINAL_SP4_SHA256:
        raise ValueError('Unexpected source SP4.CAB; review its new inventory first')
    entries = members(cab.read_bytes())
    invoke(['C:/Windows/System32/expand.exe', '-F:*', str(cab), str(original)])
    files = {p.name.casefold(): p for p in original.iterdir() if p.is_file()}
    if set(files) != {e['name'].casefold() for e in entries}:
        raise ValueError('Source CAB extraction inventory differs from its file table')
    expected, changed = {}, []
    lines = ['.OPTION EXPLICIT', '.Set Cabinet=on', '.Set Compress=on',
             '.Set CompressionType=LZX', '.Set CompressionMemory=21',
             '.Set CabinetNameTemplate=SP4.CAB', f'.Set DiskDirectoryTemplate="{rebuilt}"',
             f'.Set RptFileName="{work_dir}/sp4.rpt"', f'.Set InfFileName="{work_dir}/sp4.inf"',
             '.Set MaxDiskSize=0', '.Set MaxCabinetSize=0']
    for entry in entries:
        name, key = entry['name'], entry['name'].casefold()
        old = files[key]
        if old.stat().st_size != entry['size']:
            raise ValueError('Source extraction size mismatch: ' + name)
        payload = kernel_dir / key if key in KERNEL_NAMES else old
        expected[key] = dict(size=payload.stat().st_size, sha256=digest(payload))
        if key in KERNEL_NAMES:
            changed.append(dict(name=name, before_sha256=digest(old),
                                after_sha256=expected[key]['sha256']))
        lines.append(f'"{payload}" "{name}"')
    ddf = work_dir / 'sp4.ddf'
    ddf.write_text('\n'.join(lines) + '\n', encoding='cp1252')
    invoke(['C:/Windows/System32/makecab.exe', '/F', str(ddf)])
    output = rebuilt / 'SP4.CAB'
    table = members(output.read_bytes())
    if {e['name'].casefold() for e in table} != set(expected):
        raise ValueError('Rebuilt CAB file table changed')
    invoke(['C:/Windows/System32/expand.exe', '-F:*', str(output), str(verified)])
    verify_members(verified, expected)
    if any(digest(kernel_dir / n) != h for n, h in kernel_hashes.items()):
        raise ValueError('Kernel changed during SP4.CAB construction')
    report = dict(source_iso=str(source_iso), source_cab_sha256=digest(cab),
                  output_cab=str(output), output_cab_sha256=digest(output),
                  members_verified=len(entries), unchanged_members_verified=len(entries)-2,
                  replaced_kernels=changed, kernel_sha256=kernel_hashes,
                  expected_members=expected,
                  full_member_roundtrip_verified=True, source_iso_modified=False,
                  guest_modified=False, signature_acceptance_tested=False)
    (work_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return output, report


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_iso', type=Path)
    parser.add_argument('kernel_dir', type=Path)
    parser.add_argument('work_dir', type=Path)
    args = parser.parse_args()
    _, report = rebuild(args.source_iso, args.kernel_dir, args.work_dir)
    print(json.dumps(report, indent=2))
