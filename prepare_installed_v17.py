"""Clone the stopped v16 installation; install validated v17 kernel offline."""
from pathlib import Path
import sys, json, hashlib, struct, math, shutil, subprocess, uuid
from datetime import datetime, timezone

R = Path(__file__).resolve().parent
sys.path.insert(0, str(R.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from prepare_iteration1_vm import replace_fat_file

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def assert_stopped():
    p = subprocess.run(['powershell', '-NoProfile', '-Command',
        "@(Get-Process -Name 86Box -ErrorAction SilentlyContinue).Count"],
        check=True, capture_output=True, text=True)
    assert p.stdout.strip() == '0', '86Box must be closed before copying or writing'

def main():
    assert_stopped()
    old = R / 'vm/windows2000-386-v16'
    vm = R / 'vm/windows2000-386-v17'
    assert old.is_dir()
    if vm.exists():
        assert not (vm / 'windows2000-v17-2gb.img').exists()
        assert {p.name for p in vm.iterdir()} <= {'nvr', 'boot-cd-386.img'}
    media = json.loads((R / 'reports/iteration17-iso.json').read_text())
    iso = Path(media['output_iso'])
    assert digest(iso) == media['output_iso_sha256']
    summary = json.loads((R / 'reports/iteration17-summary.json').read_text())
    assert summary['iso_verified'] and summary['test_cases'] > 34140
    for group in summary['tests'].values():
        if isinstance(group, list):
            assert all(t['passed'] for t in group)
        else:
            assert group.get('status') == 'PASS' or group.get('passed') is True
    payload = (R / 'installer-v17/ntoskrnl.exe').read_bytes()
    payload_sha = hashlib.sha256(payload).hexdigest()
    assert payload_sha == next(t['kernel_sha256'] for t in summary['tests']['shim']
                               if t['kernel'] == 'ntoskrnl.exe')
    source = old / 'windows2000-v16-2gb.img'
    assert shutil.disk_usage(R).free > 1150 * 1024 * 1024, 'Insufficient space for preserved sparse clone'
    source_sha = digest(source)
    fs = FAT16(source)
    path = '/WINNT.1/SYSTEM32/NTOSKRNL.EXE'
    before = fs.content(path)
    assert before == (R / 'installer-v16/ntoskrnl.exe').read_bytes()
    entry = fs.files[path]
    cb = fs.spc * fs.bps
    original_clusters = fs.clusters(entry['cluster'])
    owned = set(original_clusters)
    for name, e in fs.files.items():
        if name != path:
            assert not owned.intersection(fs.clusters(e['cluster']))
    bpb = fs.read(fs.base, 512)
    sectors = struct.unpack_from('<H', bpb, 19)[0] or struct.unpack_from('<I', bpb, 32)[0]
    max_cluster = (fs.base + sectors * fs.bps - fs.dataat) // cb + 1
    needed = max(0, math.ceil(len(payload) / cb) - len(original_clusters))
    free = [c for c in range(2, min(max_cluster + 1, len(fs.fat) // 2))
            if struct.unpack_from('<H', fs.fat, c * 2)[0] == 0]
    assert len(free) >= needed
    extra = free[:needed]
    clusters = original_clusters + extra
    newfat = bytearray(fs.fat)
    changed_fat_entries = []
    if extra:
        for a, b in zip([original_clusters[-1]] + extra, extra + [0xffff]):
            struct.pack_into('<H', newfat, a * 2, b)
            changed_fat_entries.append(a)
    for i in range(fs.nf):
        assert fs.read(fs.base + (fs.res + i * fs.spf) * fs.bps, len(fs.fat)) == fs.fat
    assert_stopped()
    vm.mkdir(exist_ok=True)
    (vm / 'nvr').mkdir(exist_ok=True)
    for nv in (old / 'nvr').iterdir():
        if nv.is_file():shutil.copy2(nv, vm / 'nvr' / nv.name)
    shutil.copy2(old / 'boot-cd-386.img', vm / 'boot-cd-386.img')
    dest = vm / 'windows2000-v17-2gb.img'
    assert shutil.disk_usage(R).free > source.stat().st_size + 128*1024*1024
    with source.open('rb') as src, dest.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1<<20)
    assert digest(dest) == source_sha
    assert_stopped()
    ranges = []
    padded = payload.ljust(len(clusters) * cb, b'\0')
    with dest.open('r+b') as f:
        for i, c in enumerate(clusters):
            at = fs.dataat + (c - 2) * cb
            f.seek(at)
            f.write(padded[i * cb:(i + 1) * cb])
            ranges.append((at, at + cb))
        for i in range(fs.nf):
            fatat = fs.base + (fs.res + i * fs.spf) * fs.bps
            for c in changed_fat_entries:
                at = fatat + c * 2
                f.seek(at)
                f.write(newfat[c * 2:c * 2 + 2])
                ranges.append((at, at + 2))
        at = entry['dir_offset'] + 28
        f.seek(at)
        f.write(struct.pack('<I', len(payload)))
        ranges.append((at, at + 4))
        f.flush()
    fs.close()
    check = FAT16(dest)
    assert check.content(path) == payload and check.fat == newfat
    for i in range(check.nf):
        assert check.read(check.base + (check.res + i * check.spf) * check.bps, len(newfat)) == newfat
    check.close()
    # Prove every byte outside kernel allocation, size field, and FAT links is unchanged.
    pos = 0
    with source.open('rb') as a, dest.open('rb') as b:
        for start, end in sorted(ranges) + [(source.stat().st_size, source.stat().st_size)]:
            assert start >= pos
            a.seek(pos); b.seek(pos)
            left = start - pos
            while left:
                n = min(left, 1 << 20)
                assert a.read(n) == b.read(n), f'Unrelated bytes changed at {a.tell() - n:#x}'
                left -= n
            pos = end
    assert digest(source) == source_sha
    boot = vm / 'boot-cd-386.img'
    bf = FAT16(boot)
    bootini = bf.content('/BOOT.INI')
    menu = bf.content('/MENU.LST')
    bf.close()
    assert b'\\WINNT.1' in bootini and b'chainloader +1' in menu
    replace_fat_file(boot, '/MENU.LST', menu.replace(b'v16', b'v17'))
    bf = FAT16(boot)
    assert bf.content('/BOOT.INI') == bootini
    bf.close()
    cfg = (old / '86box.cfg').read_text()
    assert cfg.count('windows2000-v16-2gb.img') == 1
    assert cfg.count('installer v16 experimental.iso') == 1
    cfg = cfg.replace('windows2000-v16-2gb.img', 'windows2000-v17-2gb.img')
    cfg = cfg.replace('installer v16 experimental.iso', 'installer v17 experimental.iso')
    cfg = '\n'.join('uuid = ' + str(uuid.uuid4()) if l.startswith('uuid = ') else l
                    for l in cfg.splitlines()) + '\n'
    (vm / '86box.cfg').write_text(cfg)
    out = dict(utc=datetime.now(timezone.utc).isoformat(), vm=str(vm),
        source_vm=str(old), source_disk=str(source), source_disk_sha256=source_sha,
        disk=str(dest), disk_sha256=digest(dest), iso=str(iso),
        iso_sha256=media['output_iso_sha256'], kernel_path=path,
        old_kernel_sha256=hashlib.sha256(before).hexdigest(), kernel_sha256=payload_sha,
        old_kernel_bytes=len(before), new_kernel_bytes=len(payload),
        additional_clusters=len(extra), fat_copies_verified=True,
        only_kernel_and_required_allocation_changed=True, all_other_disk_bytes_unchanged=True,
        prior_vm_preserved=True, boot_ini_preserved=True, catalogs_preserved=True,
        lsass_lfh_policy_unchanged=True, cpu='Am386DX40', ram_mib=32,
        partition_mib=2048, installation_directory='WINNT.1', boot_observed=False,
        installation_complete=False)
    (R / 'reports/iteration17-vm.json').write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps(out, indent=2))

if __name__ == '__main__':
    main()
