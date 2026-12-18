"""Reboot the post-control private state, with no DXT65 installation."""
import gzip,re
from v66_common import *
from disk_delta_v66 import locked
from prepare_movzx_windows_v47 import FAT16
from boot_profiles_v58 import run

def main():
    storage(extra=48<<20,large=True);vm=PRIVATE.parent
    fs=FAT16(PRIVATE)
    try:
        assert '/WINNT.1/SYSTEM32/DXT65.DLL' not in fs.files
        startup='/DOCUME~1/ALLUSE~1.1/STARTM~1/PROGRAMS/STARTUP/B43PROBE.EXE'
        assert hashlib.sha256(fs.content(startup)).hexdigest()=='108d2470e9ae303db1de6bcc0a0a9af5b1b545282b78d41307d5492fdecd84fe'
    finally:fs.close()
    with locked(PRIVATE) as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    case=O/'Windows/master-control-reboot-r2';case.mkdir(parents=True,exist_ok=False)
    save('Windows/master-control-reboot-r2/input.json',dict(initial_disk_SHA256=digest,prior='Windows/exact-master-control-r1',DXT65_installed=False,master_attached=False,decision='Does a normal boot plus forced emulator stop reproduce NTLDR failure without DXT65? Allow900s after Winlogon for the full desktop.'))
    run(case,vm,'v66-master-control-reboot-r2',1500,900)
    p=R/'reports/v66-master-control-reboot-r2/guest-ram.bin'
    if p.exists():
        raw=p.read_bytes();out=p.with_suffix('.bin.gz');out.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(out.read_bytes())==raw;p.unlink()
    storage()

if __name__=='__main__':main()
