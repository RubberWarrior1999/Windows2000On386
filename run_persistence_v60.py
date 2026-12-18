"""Independent v60 native-SFC or process-wide file-trace experiment."""
import argparse,hashlib,json,shutil,time
from perf_storage_v59 import R,OUT as OLD,materialize,sha,pack,compress_trace
from recover_windows_v57x import FAT16,install
from boot_profiles_v58 import run
OUT=R/'reports/performance-v60'

def binaries(disk):
    fs=FAT16(disk)
    try:return {p:hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files if p!='/PAGEFILE.SYS' and p.rsplit('.',1)[-1] in ['EXE','DLL','SYS','DRV','OCX','CPL','SCR','TSP','AX','ACM']}
    finally:fs.close()

def main():
    ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['native-aligned','ntdll-trace']);ap.add_argument('--seconds',type=int,default=1800);ap.add_argument('--post-seconds',type=int,default=1500);a=ap.parse_args()
    case=OLD/'windows'/('v60-'+a.mode);case.mkdir(parents=True,exist_ok=False);vm=case/'vm';vm.mkdir();base=R/'reports/performance-v58/protected-am386-explorer'
    OUT.mkdir(parents=True,exist_ok=True);(OUT/(a.mode+'-location.json')).write_text(json.dumps(dict(case=str(case),reason='Reuse v59 storage guard and CAS namespace; revision v60 is recorded explicitly.'),indent=2))
    clone=materialize(OLD/'storage/am386-checkpoint.json',vm/'disk.img');shutil.copyfile(base/'86box.cfg',vm/'86box.cfg');shutil.copytree(base/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    changes=[install(vm/'disk.img',startup,(OLD/'probe/probe.exe').read_bytes())]
    if a.mode=='native-aligned':changes.append(install(vm/'disk.img','/WINNT.1/DRIVER~1/I386/SP4.CAB',(OLD/'persistence/source-aligned/SP4.CAB').read_bytes()))
    else:
        trace=OLD/'persistence/ntdll-trace-staged';m=json.loads((trace/'manifest.json').read_text());assert sha(trace/'ntdll.dll')==m['output_SHA256'];assert json.loads((trace/'tests.json').read_text())['status']=='PASS'
        changes.append(install(vm/'disk.img','/WINNT.1/SYSTEM32/NTDLL.DLL',(trace/'ntdll.dll').read_bytes()))
    before=binaries(vm/'disk.img');(case/'before-binaries.json').write_text(json.dumps(before,indent=2));plan=dict(clone=clone,changes=changes,config_SHA256=sha(vm/'86box.cfg'),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},probe_SHA256=sha(OLD/'probe/probe.exe'),SFC_original=True,global_SFC_disable=False,seconds=a.seconds,post_seconds=a.post_seconds,ISO_attached=False,source_protected_changed=False,normal_shutdown=False)
    (case/'plan.json').write_text(json.dumps(plan,indent=2));began=time.time();run(case,vm,'perf-v60-'+a.mode,a.seconds,a.post_seconds);ended=time.time();result=json.loads((case/'result.json').read_text())
    if not result.get('stopped_snapshot'):return
    after=binaries(vm/'disk.img');(case/'after-binaries.json').write_text(json.dumps(after,indent=2));fs=FAT16(vm/'disk.img')
    try:
        logs={p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT'] if p in fs.files}
        pf=fs.content('/PAGEFILE.SYS');(case/'PAGEFILE.raw').write_bytes(pf)
    finally:fs.close()
    report=dict(host_begin=began,host_end=ended,host_elapsed=ended-began,binary_count_before=len(before),binary_count_after=len(after),changes=[dict(path=p,before=before.get(p),after=after.get(p)) for p in sorted(set(before)|set(after)) if before.get(p)!=after.get(p)],logs=logs,clean_shutdown=False,production_promoted=False)
    (case/'persistence.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True)
    # Existing v59 storage is retained and reuses source-bound chunks; no deletion.
    pack(vm/'disk.img',OLD/'storage/objects',OLD/('v60-'+a.mode+'-disk-CAS.json'));compress_trace(case/'PAGEFILE.raw',OLD/('v60-'+a.mode+'-PAGEFILE.gz'));compress_trace(R/'reports'/('perf-v60-'+a.mode)/'guest-ram.bin',OLD/('v60-'+a.mode+'-RAM.gz'))

if __name__=='__main__':main()
