"""Preserve the successful control, restore the repaired COM disk in-place."""
import re
from v66_common import *
import disk_delta_v66 as D
from prepare_com_native_v66 import prepare

def main():
    result=read(O/'Windows/master-control-reboot-r2/result.json');assert 'error' not in result and any(p['name'].lower()=='explorer.exe' for p in result['processes'])
    folder=O/'boot/control-post-NVR';folder.mkdir(exist_ok=False);rows=[]
    for p in sorted((PRIVATE.parent/'nvr').iterdir()):
        if p.is_file():raw=p.read_bytes();(folder/p.name).write_bytes(raw);rows.append(dict(name=p.name,SHA256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
    save('boot/control-post-NVR/manifest.json',dict(files=rows,decision='Same post-control CMOS/NVR retained when restoring repaired private disk; no speculative RTC/geometry edit'))
    D.archive('master-control-after-reboot');D.restore(O/'boot/private-repaired.delta.gz',O/'boot/master-control-after-reboot.delta.gz')
    cfg=(PRIVATE.parent/'86box.cfg').read_text(encoding='utf-8-sig');cfg=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),cfg,flags=re.M);(PRIVATE.parent/'86box.cfg').write_text(cfg)
    prepare();save('Windows/native-COM/input.json',dict(restored='boot/private-repaired.delta.gz',NVR='boot/control-post-NVR/manifest.json',config=cfg,COM_workload='Existing B43R3.EXE from v65; new controller only handles native lifecycle',master_attached=False,source_DLL_optimized=False,ISO_unchanged=True))
    print('Repaired COM private disk prepared; master control recoverable; post-control CMOS retained',flush=True)

if __name__=='__main__':main()
