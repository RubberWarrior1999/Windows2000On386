"""Test a self-booting Windows disk on a preserved installation copy."""
from pathlib import Path
from datetime import datetime, timezone
import json
import shutil
import struct
import sys
import uuid

from prepare_resumed_v19 import sparse_clone, sha, verify_other_bytes
from build_v21_input_storage import add_file

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'vm/windows2000-386-v21'
TARGET = ROOT / 'vm/windows2000-386-v23'
OLD = SOURCE / 'windows2000-v21-2gb.img'
NEW = TARGET / 'windows2000-v23-2gb.img'
BOOTCODE = ROOT.parent / 'winme-386-audit/reports/install-386-v1/recovery-mbr-original.bin'
ISO = ROOT.parent / 'Windows 2000 - 386 installer v21 experimental.iso'
INI = (
    '[boot loader]\r\n'
    'timeout=0\r\n'
    'default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT.1\r\n'
    '[operating systems]\r\n'
    'multi(0)disk(0)rdisk(0)partition(1)\\WINNT.1="Windows 2000 386-compatible" /fastdetect\r\n'
).encode('ascii')


def main():
    reuse = '--reuse-v22' in sys.argv
    if reuse:
        assert TARGET.exists() and NEW.exists(), 'Missing preverified v22 copy'
    else:
        assert not TARGET.exists(), 'Refusing to overwrite an existing iteration'
    assert OLD.is_file() and BOOTCODE.is_file() and ISO.is_file()
    from sys import path
    path.insert(0, str(ROOT.parent / 'nt4-386-audit'))
    from inspect_installed_boot import FAT16
    aux = FAT16(SOURCE / 'boot-cd-386.img')
    payloads = {'/NTLDR': aux.content('/NTLDR'), '/NTDETECT.COM': aux.content('/NTDETECT.COM'), '/BOOT.INI': INI}
    aux.close()
    original = FAT16(OLD)
    prior = {name: sha_bytes(original.content(name)) for name in original.files}
    assert not any(name in original.files for name in payloads)
    pbr = original.read(original.base, 512)
    assert b'NTLDR' in pbr and pbr[510:512] == b'\x55\xaa'
    original.close()
    source_hash = sha(OLD)
    if reuse:
        assert sha(NEW) == source_hash, 'Reused copy differs from v21'
        written = 0
    else:
        TARGET.mkdir()
        written = sparse_clone(OLD, NEW)
    ranges = []
    for name, data in payloads.items():
        r, _ = add_file(NEW, name, data)
        ranges += r
    code = BOOTCODE.read_bytes()
    assert len(code) == 512 and code[510:512] == b'\x55\xaa'
    with OLD.open('rb') as f: old_mbr = f.read(512)
    with NEW.open('r+b') as f:
        mbr = bytearray(f.read(512))
        assert mbr == old_mbr
        assert mbr[:440] == bytes(440)
        assert mbr[0x1be] == 0 and mbr[0x1c2] in (0x06, 0x0e)
        signature = mbr[440:444]
        partition = mbr[0x1be:0x1fe]
        mbr[:440] = code[:440]
        mbr[0x1be] = 0x80
        assert mbr[440:444] == signature and mbr[0x1bf:0x1fe] == partition[1:]
        assert mbr[510:512] == b'\x55\xaa'
        f.seek(0); f.write(mbr)
    ranges += [(0, 440), (0x1be, 0x1bf)]
    verify_other_bytes(OLD, NEW, ranges)
    new = FAT16(NEW)
    assert all(new.content(name) == data for name, data in payloads.items())
    assert all(sha_bytes(new.content(name)) == digest for name, digest in prior.items())
    assert new.read(new.base,512) == pbr
    new.close()
    assert sha(OLD) == source_hash
    if not reuse:
        shutil.copytree(SOURCE / 'nvr', TARGET / 'nvr')
    shutil.copy2(SOURCE / 'boot-cd-386.img', TARGET / 'boot-cd-386.img')
    cfg = (SOURCE / '86box.cfg').read_text(encoding='utf-8-sig')
    cfg = cfg.replace('hdd_01_fn = boot-cd-386.img', 'hdd_01_fn = windows2000-v23-2gb.img')
    cfg = cfg.replace('hdd_01_parameters = 17, 4, 306, 0, ide', 'hdd_01_parameters = 63, 16, 4390, 0, ide')
    for line in ('hdd_02_fn = windows2000-v21-2gb.img\n', 'hdd_02_ide_channel = 0:1\n',
                 'hdd_02_parameters = 63, 16, 4390, 0, ide\n', 'hdd_02_speed = ramdisk\n'):
        assert line in cfg
        cfg = cfg.replace(line, '')
    cfg = cfg.replace('hdc_1 = xtide_at_1ch', 'hdc_1 = ide_pci')
    cfg = '\n'.join('uuid = ' + str(uuid.uuid4()) if line.startswith('uuid = ') else line for line in cfg.splitlines()) + '\n'
    (TARGET / '86box.cfg').write_text(cfg, encoding='utf-8')
    report = {
        'utc': datetime.now(timezone.utc).isoformat(), 'purpose': 'test Windows as sole primary-master boot disk',
        'source': str(OLD), 'source_sha256': source_hash, 'target': str(NEW), 'target_sha256': sha(NEW),
        'sparse_bytes_written': written, 'boot_code_source': str(BOOTCODE), 'boot_code_sha256': sha(BOOTCODE),
        'boot_code_first_440_bytes_only': True, 'mbr_signature_preserved': signature.hex(),
        'partition_table_preserved_except_active_flag': True,
        'boot_files': {n: {'bytes': len(d), 'sha256': sha_bytes(d)} for n,d in payloads.items()},
        'all_previous_files_preserved': True, 'previous_pbr_preserved': True,
        'all_other_disk_bytes_preserved': True, 'source_unchanged': True,
        'controller': 'ide_pci', 'windows_disk_ide_channel': '0:0',
        'vm_config': str(TARGET / '86box.cfg'), 'iso': str(ISO), 'iso_sha256': sha(ISO),
        'guest_tested': False,
    }
    (ROOT / 'reports/iteration23-self-boot.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2), flush=True)


def sha_bytes(value):
    import hashlib
    return hashlib.sha256(value).hexdigest()


if __name__ == '__main__':
    main()
