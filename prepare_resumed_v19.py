"""Clone the stopped v18 installation sparsely and update only v19 recovery files."""
from pathlib import Path
import ctypes, hashlib, json, os, re, shutil, struct, subprocess, sys, uuid
from datetime import datetime, timezone

R = Path(__file__).resolve().parent
sys.path.insert(0, str(R.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from prepare_iteration1_vm import replace_fat_file
from prepare_resumed_v18 import replace_existing

OLD = R / 'vm/windows2000-386-v18'
VM = R / 'vm/windows2000-386-v19'
SRC = OLD / 'windows2000-v18-2gb.img'
DST = VM / 'windows2000-v19-2gb.img'
ISO = R.parent / 'Windows 2000 - 386 installer v19 experimental.iso'

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def stopped():
    cp = subprocess.run(['powershell', '-NoProfile', '-Command',
        '@(Get-Process 86Box -ErrorAction SilentlyContinue).Count'],
        check=True, capture_output=True, text=True)
    assert cp.stdout.strip() == '0', 'Do not copy or write a disk open in 86Box'

def sparse_clone(source, target):
    import msvcrt
    assert source.stat().st_size == 2265661440 and not target.exists()
    with source.open('rb') as a, target.open('xb') as b:
        handle = msvcrt.get_osfhandle(b.fileno())
        returned = ctypes.c_ulong()
        ok = ctypes.windll.kernel32.DeviceIoControl(
            ctypes.c_void_p(handle), 0x900c4, None, 0, None, 0,
            ctypes.byref(returned), None)
        assert ok, f'FSCTL_SET_SPARSE failed: {ctypes.get_last_error()}'
        # Python's Windows ftruncate/_chsize_s eagerly allocates this file.
        # SetEndOfFile preserves the sparse allocation after FSCTL_SET_SPARSE.
        end = ctypes.c_longlong(source.stat().st_size)
        position = ctypes.c_longlong()
        assert ctypes.windll.kernel32.SetFilePointerEx(
            ctypes.c_void_p(handle), end, ctypes.byref(position), 0)
        assert position.value == end.value
        assert ctypes.windll.kernel32.SetEndOfFile(ctypes.c_void_p(handle))
        written = 0
        at = 0
        # 4 KiB sparse granularity keeps this 2.1 GiB image within free space.
        while block := a.read(4096):
            if block.strip(b'\0'):
                b.seek(at)
                b.write(block)
                written += len(block)
            at += len(block)
        b.flush()
        os.fsync(b.fileno())
    assert target.stat().st_size == source.stat().st_size
    assert sha(source) == sha(target)
    return written

def verify_other_bytes(source, target, ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    pos = 0
    with source.open('rb') as a, target.open('rb') as b:
        for start, end in merged + [(source.stat().st_size, source.stat().st_size)]:
            a.seek(pos)
            b.seek(pos)
            remaining = start - pos
            while remaining:
                n = min(remaining, 1 << 20)
                assert a.read(n) == b.read(n), f'Unrelated disk bytes changed at {a.tell()-n:#x}'
                remaining -= n
            pos = end

def main():
    stopped()
    assert SRC.is_file() and ISO.is_file() and not VM.exists()
    iso_report = json.loads((R/'reports/iteration19-iso.json').read_text())
    assert iso_report['output_iso_sha256'] == sha(ISO)
    matrix = json.loads((R/'reports/iteration19-all-driver-tests-latest.json').read_text())
    assert matrix['status'] == 'PASS' and not matrix['smoke']
    replacements = [
        ('/WINNT.1/SYSTEM32/NTOSKRNL.EXE', R/'installer-v19/ntoskrnl.exe', R/'installer-v18/ntoskrnl.exe'),
        ('/WINNT.1/SYSTEM32/SFC.DLL', R/'installer-v19/sfc.dll', R/'installer-v18/sfc.dll'),
        ('/WINNT.1/SYSTEM32/DLLCACHE/SFC.DLL', R/'installer-v19/sfc.dll', R/'installer-v18/sfc.dll'),
        ('/WINNT.1/DRIVER~1/I386/SP4.CAB', R/'installer-v19/sp4-rebuild/rebuilt/SP4.CAB', R/'installer-v18/sp4-rebuild/rebuilt/SP4.CAB'),
    ]
    before_hash = sha(SRC)
    fs = FAT16(SRC)
    assert b'GUI mode Setup has finished' in fs.content('/WINNT.1/SETUPACT.LOG')
    for path, new, old in replacements:
        assert sha(new) != sha(old)
        assert hashlib.sha256(fs.content(path)).hexdigest() == sha(old), path
    protected = {p: hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files
                 if '/CATROOT/' in p or p.endswith(('/SETUPACT.LOG','/SETUPERR.LOG'))}
    fs.close()
    assert shutil.disk_usage(R).free > 900 * 1024**2
    VM.mkdir()
    try:
        stopped()
        written = sparse_clone(SRC, DST)
        stopped()
        ranges = []
        changes = []
        for path, new, _ in replacements:
            rr, detail = replace_existing(DST, path, new.read_bytes())
            ranges += rr
            changes.append(detail)
        verify_other_bytes(SRC, DST, ranges)
        check = FAT16(DST)
        for p, digest in protected.items():
            assert hashlib.sha256(check.content(p)).hexdigest() == digest
        check.close()
        assert sha(SRC) == before_hash
        shutil.copytree(OLD/'nvr', VM/'nvr')
        shutil.copy2(OLD/'boot-cd-386.img', VM/'boot-cd-386.img')
        boot = VM/'boot-cd-386.img'
        bf = FAT16(boot)
        menu = bf.content('/MENU.LST')
        bootini = bf.content('/BOOT.INI')
        bf.close()
        assert b'chainloader +1' in menu and b'\\WINNT.1' in bootini
        replace_fat_file(boot, '/MENU.LST', re.sub(rb'Windows 2000 v\d+', b'Windows 2000 v19', menu))
        cfg = (OLD/'86box.cfg').read_text().replace(SRC.name, DST.name).replace(
            'Windows 2000 - 386 installer v18 experimental.iso', ISO.name)
        cfg = '\n'.join('uuid = ' + str(uuid.uuid4()) if line.startswith('uuid = ') else line
                        for line in cfg.splitlines()) + '\n'
        assert 'v18' not in cfg
        (VM/'86box.cfg').write_text(cfg)
        report = dict(utc=datetime.now(timezone.utc).isoformat(), vm=str(VM),
                      source_disk=str(SRC), source_disk_sha256=before_hash,
                      disk=str(DST), disk_sha256=sha(DST), sparse_written_bytes=written,
                      iso=str(ISO), iso_sha256=sha(ISO), replacements=changes,
                      unrelated_disk_bytes_unchanged=True, catalogs_and_logs_preserved=True,
                      source_v18_unchanged=True, resumed_existing_installation=True,
                      installation_complete=False, boot_observed=False)
        (R/'reports/iteration19-vm.json').write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report, indent=2), flush=True)
    except BaseException:
        # Preserve the partial clone for inspection; never touch the v18 source.
        raise

if __name__ == '__main__':
    main()
