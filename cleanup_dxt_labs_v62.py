"""Remove only our failed, reproducible v61 lab disk after preserving inputs."""
import json
from pathlib import Path
from contracts_v61 import put
from active_helpers_v58 import read,sha
from dxt_windows_frequency_v61 import LAB,FAT16,digest

def main():
    lab=LAB.resolve();disk=(lab/'vm-am386/disk.img').resolve();assert disk.is_relative_to(lab) and disk.name=='disk.img'
    plan=read(lab/'plan.json');log=read(lab/'guest-log.json');assert not log['completed'] and plan['strict_source_not_attached'] and not plan['ISO_attached']
    assert disk!=Path(plan['source']).resolve();archive=lab/'failed-v47-inputs';archive.mkdir(exist_ok=True)
    fs=FAT16(disk);files=[]
    try:
        startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
        for guest,name in [(startup,'B43PROBE.EXE'),('/WINNT.1/SYSTEM32/DXTMSFT.DLL','DXTMSFT.DLL')]:
            raw=fs.content(guest);p=archive/name;p.write_bytes(raw);files.append(dict(guest=guest,archive=str(p),sha256=sha(raw)))
    finally:fs.close()
    record=dict(removed=str(disk),bytes=disk.stat().st_size,sha256=digest(disk),reason='Disposable failed v47 frequency boot, no guest workload; release space for the protected-v58 clone',source_plan=plan,archived_inputs=files,diagnostics_preserved=True,strict_source_untouched=True,ISO_untouched=True,regeneration='Fresh locked copy of plan.source, original loader copy and changes; use archived B43PROBE.EXE and DXTMSFT.DLL, retained boot.img, 86box.cfg and nvr')
    put('DXTMSFT/windows-frequency/failed-v47-disk-retirement.json',record)
    # Exact verified file only; never enumerate or recursively remove a folder.
    disk.unlink();print('Retired only failed disposable v47 disk',record['bytes'],flush=True)

if __name__=='__main__':main()
