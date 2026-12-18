"""Switch only the stopped private VM to the retained disk's original rdisk0 boot layout."""
import json
from recover_windows_v57x import VM,O,FAT16,h
def main():
    fs=FAT16(VM/'disk.img')
    try:
        mbr=fs.read(0,512);ini=fs.content('/BOOT.INI');assert mbr[510:512]==b'\x55\xaa' and mbr[446]==0x80
        assert b'rdisk(0)' in ini and b'\\WINNT.1' in ini and b'NTLDR' in fs.read(fs.base,512)
        report=dict(boot_ini=ini.decode(),MBR_sha256=h(mbr),primary_disk_only=True,source_disk_modified=False,private_disk_modified=False)
    finally:fs.close()
    path=VM/'86box.cfg';before=path.read_text();backup=O/'two-disks-config.snapshot'
    if not backup.exists():backup.write_text(before)
    text=before.replace('hdd_01_fn = boot.img','hdd_01_fn = disk.img').replace('hdd_01_parameters = 17, 4, 306, 0, ide','hdd_01_parameters = 63, 16, 4390, 0, ide')
    text='\n'.join(line for line in text.splitlines() if not line.startswith('hdd_02_'))+'\n';path.write_text(text)
    (O/'selfboot-plan.json').write_text(json.dumps(report,indent=2));print('SELFBOOT CONTROL READY: exact on-disk rdisk0 WINNT.1; no disk/ISO writes')
if __name__=='__main__':main()
