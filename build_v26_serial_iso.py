"""Carry the physically validated Microsoft serial binding into install media."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, io, json, shutil, sys
R = Path(__file__).resolve().parent
sys.path.insert(0, str(R.parent / 'xp486-cpuid/tools/python'))
import pycdlib
from build_v24_pci_iso import listing

def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def main():
    source = R.parent / 'Windows 2000 - 386 installer v25 experimental.iso'
    target = R.parent / 'Windows 2000 - 386 installer v26 experimental.iso'
    obsolete = R.parent / 'Windows 2000 - 386 installer v24 experimental.iso'
    out = R / 'installer-v26'
    previous = json.loads((R / 'reports/iteration25-bus-iso.json').read_text())
    assert sha(source) == previous['iso_sha256']
    assert not target.exists()
    if out.exists():
        assert {p.name for p in out.iterdir()} <= {'HIVESYS.INF.before','TXTSETUP.SIF.before','HIVESYS.INF','TXTSETUP.SIF'}
    cd = pycdlib.PyCdlib(); cd.open(str(source))
    before = {kind: listing(cd, kind) for kind in ('iso_path', 'joliet_path')}
    out.mkdir(exist_ok=True)
    patched = {}
    for name in ('HIVESYS.INF', 'TXTSETUP.SIF'):
        path = '/I386/' + name
        b = io.BytesIO(); cd.get_file_from_iso_fp(b, iso_path=path)
        raw = b.getvalue(); (out / (name + '.before')).write_bytes(raw)
        text = raw.decode('cp1252')
        if name == 'HIVESYS.INF':
            assert 'criticaldevicedatabase\\*pnp0f01' not in text.lower()
            assert 'criticaldevicedatabase\\serial_mouse' not in text.lower()
            pos = text.index('[AddReg]') + len('[AddReg]')
            extra = '\r\n; v26: Microsoft serial mouse binding verified on the installed test disk.\r\n'
            for ident in ('*pnp0f01', 'serial_mouse'):
                key = '\\'.join(('SYSTEM','CurrentControlSet','Control','CriticalDeviceDatabase',ident))
                for field, value in [('Service','sermouse'),('ClassGUID','{4D36E96F-E325-11CE-BFC1-08002BE10318}')]:
                    extra += f'HKLM,"{key}","{field}",0x00000000,"{value}"\r\n'
            text = text[:pos] + extra + text[pos:]
        else:
            line = 'SERIAL_MOUSE = "sermouse",{4D36E96F-E325-11CE-BFC1-08002BE10318}'
            assert text.count(line) == 1 and '*PNP0F01 =' not in text
            text = text.replace(line, '*PNP0F01 = "sermouse",{4D36E96F-E325-11CE-BFC1-08002BE10318}\r\n' + line)
        p = out / name; p.write_bytes(text.encode('cp1252')); patched[path] = p
    e = cd.eltorito_boot_catalog.initial_entry
    meta = (e.boot_indicator,e.boot_media_type,e.load_segment,e.system_type,e.sector_count)
    with source.open('rb') as f:
        f.seek(e.load_rba*2048); boot = f.read(e.sector_count*512)
    removed = None
    if shutil.disk_usage(R).free < source.stat().st_size + 16*1024**2:
        # The user explicitly requested replacing the old test version to save space.
        # The only running instance was checked separately and mounts v25.
        assert obsolete.resolve().parent == R.parent.resolve()
        assert sha(obsolete) == previous['source_sha256']
        cfg = (R / 'vm/windows2000-386-v24-clean-test/86box.cfg').read_text().replace('\\','/').lower()
        assert source.as_posix().lower() in cfg and obsolete.as_posix().lower() not in cfg
        removed = {'path':str(obsolete),'sha256':sha(obsolete),'replaced_by':str(target)}
        (out / 'obsolete-media.json').write_text(json.dumps(removed,indent=2)+'\n')
        obsolete.unlink()
    assert shutil.disk_usage(R).free > source.stat().st_size + 16*1024**2
    for path,p in patched.items():
        cd.rm_file(iso_path=path); cd.add_file(str(p),iso_path=path,joliet_path=path)
    cd.write(str(target)); cd.close()
    check = pycdlib.PyCdlib(); check.open(str(target))
    for kind in ('iso_path','joliet_path'):
        after = listing(check,kind)
        assert set(after) == set(before[kind])
        assert all(after[p] == sha(patched[p]) for p in patched)
        ignore = lambda d: {p:h for p,h in d.items() if p not in patched and 'BOOT.CAT' not in p}
        assert ignore(after) == ignore(before[kind])
    e = check.eltorito_boot_catalog.initial_entry
    assert (e.boot_indicator,e.boot_media_type,e.load_segment,e.system_type,e.sector_count) == meta
    with target.open('rb') as f:
        f.seek(e.load_rba*2048); assert f.read(e.sector_count*512) == boot
    check.close(); assert sha(source) == previous['iso_sha256']
    report = {'utc':datetime.now(timezone.utc).isoformat(),'iteration':26,
        'iso':str(target),'iso_sha256':sha(target),'bytes':target.stat().st_size,
        'source':str(source),'source_sha256':sha(source),'changes':{p:sha(v) for p,v in patched.items()},
        'all_other_iso_and_joliet_files_unchanged':True,'boot_image_unchanged':True,
        'kernel_and_cabinets_unchanged':True,'fresh_install_tested':False,
        'physical_user_confirmations':['keyboard and Microsoft InPort','PS/2 mouse','Microsoft serial mouse movement and clicks'],
        'other_serial_protocols_tested':False,'classic_bus_mice_supported':False,
        'uart_emulator_fix_applied':False,'old_media_replaced':removed,
        'live_vm_restarted':False,'live_vm_cd_changed':False}
    (R / 'reports/iteration26-summary.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__ == '__main__': main()
