"""Build v24 install media with the PCI boot bus enabled and staged."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, io, json, sys

R = Path(__file__).resolve().parent
sys.path.insert(0, str(R.parent / 'xp486-cpuid/tools/python'))
import pycdlib

SRC = R.parent / 'Windows 2000 - 386 installer v21 experimental.iso'
DST = R.parent / 'Windows 2000 - 386 installer v24 experimental.iso'
OUT = R / 'installer-v24'


def digest(b):
    return hashlib.sha256(b).hexdigest()


def listing(cd, kind):
    out = {}
    for parent, _, files in cd.walk(**{kind: '/'}):
        for name in files:
            p = parent.rstrip('/') + '/' + name
            b = io.BytesIO()
            cd.get_file_from_iso_fp(b, **{kind: p})
            out[p] = digest(b.getvalue())
    return out


def main():
    assert SRC.is_file() and not DST.exists() and not OUT.exists()
    assert digest(SRC.read_bytes()) == '3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362'
    OUT.mkdir()
    source = {
        '/I386/HIVESYS.INF': R / 'installer-v21/HIVESYS.patched.INF',
        '/I386/TXTSETUP.SIF': R / 'installer-v21/TXTSETUP.patched.SIF',
    }
    replacements = {
        '/I386/HIVESYS.INF': (b'HKLM,"SYSTEM\\CurrentControlSet\\Services\\PCI","Start",0x00010003,4',
                              b'HKLM,"SYSTEM\\CurrentControlSet\\Services\\PCI","Start",0x00010003,0'),
        '/I386/TXTSETUP.SIF': (b'pci.sys = 2,,,,,,2_,4,1', b'pci.sys = 2,,,,,,2_,4,0,0'),
    }
    for name, path in source.items():
        b = path.read_bytes()
        old, new = replacements[name]
        assert b.count(old) == 1
        patched = b.replace(old, new)
        (OUT / name.split('/')[-1]).write_bytes(patched)
    cd = pycdlib.PyCdlib()
    cd.open(str(SRC))
    original = {kind: listing(cd, kind) for kind in ('iso_path', 'joliet_path')}
    entry = cd.eltorito_boot_catalog.initial_entry
    boot_meta = (entry.boot_indicator, entry.boot_media_type, entry.load_segment,
                 entry.system_type, entry.sector_count)
    with SRC.open('rb') as f:
        f.seek(entry.load_rba * 2048)
        boot = f.read(entry.sector_count * 512)
    for name in replacements:
        cd.rm_file(iso_path=name)
        cd.add_file(str(OUT / name.split('/')[-1]), iso_path=name, joliet_path=name)
    cd.write(str(DST))
    cd.close()
    check = pycdlib.PyCdlib()
    check.open(str(DST))
    for kind in ('iso_path', 'joliet_path'):
        actual = listing(check, kind)
        for name in replacements:
            assert actual[name] == digest((OUT / name.split('/')[-1]).read_bytes())
        assert {k:v for k,v in actual.items() if k not in replacements and 'BOOT.CAT' not in k} == {
            k:v for k,v in original[kind].items() if k not in replacements and 'BOOT.CAT' not in k}
    entry = check.eltorito_boot_catalog.initial_entry
    assert (entry.boot_indicator, entry.boot_media_type, entry.load_segment,
            entry.system_type, entry.sector_count) == boot_meta
    with DST.open('rb') as f:
        f.seek(entry.load_rba * 2048)
        assert f.read(entry.sector_count * 512) == boot
    check.close()
    assert digest(SRC.read_bytes()) == '3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362'
    report = {'utc': datetime.now(timezone.utc).isoformat(), 'source': str(SRC),
              'source_sha256': digest(SRC.read_bytes()), 'iso': str(DST),
              'iso_sha256': digest(DST.read_bytes()), 'changes': {
                  k: digest((OUT / k.split('/')[-1]).read_bytes()) for k in replacements},
              'pci_sys_payload_already_exact': True,
              'all_other_files_unchanged': True, 'boot_image_unchanged': True,
              'guest_installer_tested': False}
    target = R / 'reports/iteration24-pci-iso.json'
    target.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'report': str(target), 'iso': str(DST)}, indent=2))


if __name__ == '__main__':
    main()
