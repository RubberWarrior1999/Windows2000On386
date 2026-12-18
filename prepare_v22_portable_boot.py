"""Make a preserved, testable copy with BIOS ARC boot and native PCI IDE."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import shutil
import uuid

from prepare_iteration1_vm import replace_fat_file
from prepare_resumed_v19 import sparse_clone, sha

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'vm/windows2000-386-v21'
TARGET = ROOT / 'vm/windows2000-386-v22'
OLD_DISK = SOURCE / 'windows2000-v21-2gb.img'
NEW_DISK = TARGET / 'windows2000-v22-2gb.img'
ISO = ROOT.parent / 'Windows 2000 - 386 installer v21 experimental.iso'
BOOTINI = (
    '[boot loader]\r\n'
    'timeout=3\r\n'
    'default=multi(0)disk(0)rdisk(1)partition(1)\\WINNT.1\r\n'
    '[operating systems]\r\n'
    'multi(0)disk(0)rdisk(1)partition(1)\\WINNT.1="Windows 2000 386-compatible (BIOS IDE)" /fastdetect\r\n'
    'signature(b985f73d)disk(1)rdisk(0)partition(1)\\WINNT.1="Previous signature path (diagnostic)" /fastdetect\r\n'
).encode('ascii')


def main():
    assert not TARGET.exists(), 'Refusing to overwrite an existing iteration'
    assert OLD_DISK.is_file() and ISO.is_file()
    assert shutil.disk_usage(ROOT).free > OLD_DISK.stat().st_size + 250_000_000
    source_hash = sha(OLD_DISK)
    helper_hash = sha(SOURCE / 'boot-cd-386.img')
    TARGET.mkdir()
    written = sparse_clone(OLD_DISK, NEW_DISK)
    shutil.copy2(SOURCE / 'boot-cd-386.img', TARGET / 'boot-cd-386.img')
    shutil.copytree(SOURCE / 'nvr', TARGET / 'nvr')
    replace_fat_file(TARGET / 'boot-cd-386.img', '/BOOT.INI', BOOTINI)
    from sys import path
    path.insert(0, str(ROOT.parent / 'nt4-386-audit'))
    from inspect_installed_boot import FAT16
    f = FAT16(TARGET / 'boot-cd-386.img')
    assert f.content('/BOOT.INI') == BOOTINI
    f.close()
    cfg = (SOURCE / '86box.cfg').read_text(encoding='utf-8-sig')
    assert 'windows2000-v21-2gb.img' in cfg and 'hdc_1 = xtide_at_1ch' in cfg
    cfg = cfg.replace('windows2000-v21-2gb.img', 'windows2000-v22-2gb.img')
    cfg = cfg.replace('hdc_1 = xtide_at_1ch', 'hdc_1 = ide_pci')
    cfg = '\n'.join('uuid = ' + str(uuid.uuid4()) if line.startswith('uuid = ') else line for line in cfg.splitlines()) + '\n'
    (TARGET / '86box.cfg').write_text(cfg, encoding='utf-8')
    assert sha(OLD_DISK) == source_hash and sha(NEW_DISK) == source_hash
    assert sha(SOURCE / 'boot-cd-386.img') == helper_hash
    report = {
        'utc': datetime.now(timezone.utc).isoformat(),
        'purpose': 'isolate BIOS ARC path and native PCI IDE from v21 STOP 0x7B',
        'source_disk': str(OLD_DISK), 'source_disk_sha256': source_hash,
        'target_disk': str(NEW_DISK), 'target_disk_sha256': sha(NEW_DISK),
        'sparse_bytes_written': written, 'source_helper_sha256': helper_hash,
        'target_helper_sha256': sha(TARGET / 'boot-cd-386.img'),
        'boot_ini': BOOTINI.decode('ascii'), 'controller': 'ide_pci',
        'vm_config': str(TARGET / '86box.cfg'),
        'iso': str(ISO), 'iso_sha256': sha(ISO),
        'source_unchanged': True, 'guest_tested': False,
    }
    (ROOT / 'reports/iteration22-portable-boot.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2), flush=True)


if __name__ == '__main__':
    main()
