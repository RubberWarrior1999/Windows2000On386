"""Exact-master control in the reusable private slot; master never attached."""
import re,gzip
from v66_common import *
from disk_delta_v66 import locked
from boot_profiles_v58 import run

def main():
    storage(extra=48<<20,large=True)
    with locked(PRIVATE) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==EXPECTED
    vm=PRIVATE.parent;cfg=(vm/'86box.cfg').read_text(encoding='utf-8-sig');cfg=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),cfg,flags=re.M);(vm/'86box.cfg').write_text(cfg)
    case=O/'Windows/exact-master-control-r1';case.mkdir(parents=True,exist_ok=False)
    save('Windows/exact-master-control-r1/input.json',dict(initial_disk_SHA256=EXPECTED,config=cfg,master_attached=False,private_reused=True,decision='Does exact master boot with the same release emulator, platform and private NVR?'))
    run(case,vm,'v66-exact-master-control-r1',1200,180)
    p=R/'reports/v66-exact-master-control-r1/guest-ram.bin'
    if p.exists():
        raw=p.read_bytes();out=p.with_suffix('.bin.gz');out.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(out.read_bytes())==raw;p.unlink()
    storage()

if __name__=='__main__':main()
