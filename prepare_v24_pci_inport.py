"""Preserve v23 and prepare a PCI-bootable, InPort-mouse test copy."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, json, shutil, struct, sys, uuid

R = Path(__file__).resolve().parent
sys.path.insert(0, str(R.parent / 'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v19 import stopped, sparse_clone, verify_other_bytes, sha
from prepare_resumed_v18 import replace_existing
from build_v21_input_storage import add_file

SRC = R / 'vm/windows2000-386-v23/windows2000-v23-2gb.img'
DIR = R / 'vm/windows2000-386-v24'
DST = DIR / 'windows2000-v24-2gb.img'
PCI = R / 'installer-v19/sp4-rebuild/verified/pci.sys'
HIVE_PATH = '/WINNT.1/SYSTEM32/CONFIG/SYSTEM'
PCI_PATH = '/WINNT.1/SYSTEM32/DRIVERS/PCI.SYS'


def patch_system(raw):
    b = bytearray(raw)
    h = Hive(raw)
    edits = []
    for cs in ('ControlSet001', 'ControlSet002'):
        v = h.values(h.key(cs + r'\Services\PCI'))['Start']
        assert v['type'] == 4 and v['value'] == 4 and v['length'] == 4
        at = int(v['data_offset'], 16)
        assert b[at:at + 4] == struct.pack('<I', 4)
        b[at:at + 4] = struct.pack('<I', 0)
        edits.append({'key': cs + r'\Services\PCI', 'name': 'Start',
                      'old': 4, 'new': 0, 'offset': at})
    check = Hive(bytes(b))
    assert all(check.values(check.key(x['key']))['Start']['value'] == 0 for x in edits)
    assert len(b) == len(raw)
    changed = {i for i, (a, c) in enumerate(zip(raw, b)) if a != c}
    assert changed <= {j for x in edits for j in range(x['offset'], x['offset'] + 4)}
    return bytes(b), edits


def main():
    stopped()
    assert SRC.is_file() and PCI.is_file() and not DIR.exists()
    assert shutil.disk_usage(R).free > 2_500_000_000
    assert sha(PCI) == '4cc4e7720ade57c336c050eed1dd67db9f9e0c57329ad6dc809d476b6d948dc8'
    fs = FAT16(SRC)
    try:
        assert PCI_PATH not in fs.files
        original = fs.content(HIVE_PATH)
        new_hive, edits = patch_system(original)
    finally:
        fs.close()
    before = sha(SRC)
    DIR.mkdir()
    written = sparse_clone(SRC, DST)
    stopped()
    ranges, hive_change = replace_existing(DST, HIVE_PATH, new_hive)
    rr, pci_change = add_file(DST, PCI_PATH, PCI.read_bytes())
    ranges += rr
    verify_other_bytes(SRC, DST, ranges)
    fs = FAT16(DST)
    try:
        assert fs.content(HIVE_PATH) == new_hive
        assert fs.content(PCI_PATH) == PCI.read_bytes()
    finally:
        fs.close()
    assert sha(SRC) == before
    old_dir = SRC.parent
    shutil.copytree(old_dir / 'nvr', DIR / 'nvr')
    cfg = (old_dir / '86box.cfg').read_text(encoding='utf-8-sig')
    assert 'mouse_type = logibus' in cfg
    cfg = cfg.replace(SRC.name, DST.name).replace('mouse_type = logibus', 'mouse_type = msbus')
    cfg = '\n'.join('uuid = ' + str(uuid.uuid4()) if s.startswith('uuid = ') else s
                    for s in cfg.splitlines()) + '\n'
    cfg += '\n[Microsoft Bus Mouse (InPort)]\nbase = 023C\nirq = 5\nbuttons = 2\n'
    (DIR / '86box.cfg').write_text(cfg, encoding='utf-8')
    report = {'utc': datetime.now(timezone.utc).isoformat(), 'source': str(SRC),
              'source_sha256': before, 'target': str(DST), 'target_sha256': sha(DST),
              'sparse_written_bytes': written, 'registry_edits': edits,
              'disk_changes': [hive_change, pci_change],
              'unrelated_disk_bytes_unchanged': True, 'source_unchanged': True,
              'mouse': {'previous': 'logibus', 'test': 'msbus',
                        'installed_driver': 'inport.sys', 'movement_verified': False},
              'pci_boot_verified': False, 'guest_launched': False}
    out = R / 'reports/iteration24-pci-inport.json'
    out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'report': str(out), 'target': str(DST), 'source_unchanged': True}, indent=2))


if __name__ == '__main__':
    main()
