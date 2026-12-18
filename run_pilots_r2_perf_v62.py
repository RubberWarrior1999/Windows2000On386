import json,shutil,time
from perf_storage_v59 import R,OUT as STORE,materialize,sha,pack,compress_trace
from run_persistence_v60 import binaries
from build_checkpoint_probes_v58 import build
import recover_windows_v57x as rec
from boot_profiles_v58 import run
OUT=R/'reports/performance-v62'
def main():
    payload=OUT/'pilot-launcher';payload.mkdir(exist_ok=False);manifest=build(R/'pilot_launcher_perf_v62.c',payload/'launcher.exe',['-lkernel32']);(payload/'build.json').write_text(json.dumps(manifest,indent=2))
    case=STORE/'windows/v62-pilots-r2';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir();source=STORE/'windows/v60-native-aligned/vm';clone=materialize(STORE/'v60-native-aligned-disk-CAS.json',vm/'disk.img');shutil.copyfile(source/'86box.cfg',vm/'86box.cfg');shutil.copytree(source/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    before=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    changes=[rec.install(vm/'disk.img',startup,(payload/'launcher.exe').read_bytes())]
    for path,host in [('/B62SD.EXE',OUT/'component-pilot-r2/component-pilot.exe'),('/B62KR.EXE',OUT/'kernel32-pilot/kernel32-pilot.exe')]:changes.append(rec.install(vm/'disk.img',path,host.read_bytes()))
    logs=['/B62WR.TXT','/B62SD.TXT','/B62KR.TXT','/B62KRCH.TXT']
    for path in logs:changes.append(rec.install(vm/'disk.img',path,b'V62 SENTINEL NOT EXECUTED\r\n'))
    prepared=binaries(vm/'disk.img');(case/'plan.json').write_text(json.dumps(dict(clone=clone,changes=changes,before_count=len(before),prepared_count=len(prepared),ISO_attached=False,system_DLLs_installed=False,production_promoted=False),indent=2));began=time.time();run(case,vm,'perf-v62-pilots-r2',1050,750)
    after=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:guest={p:fs.content(p).decode(errors='replace') for p in logs if p in fs.files};(case/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    report=dict(host_elapsed=time.time()-began,logs=guest,unexpected_binary_drift=[dict(path=p,before=prepared.get(p),after=after.get(p)) for p in sorted(set(prepared)|set(after)) if prepared.get(p)!=after.get(p)],production_promoted=False,Windows_system_performance_claim=False,scope='Instrumented process-local tests only; first-entry breakpoint is a path witness, not a frequency count.')
    (case/'pilots.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True);pack(vm/'disk.img',STORE/'storage/objects',STORE/'v62-pilots-r2-disk-CAS.json');compress_trace(case/'PAGEFILE.raw',STORE/'v62-pilots-r2-PAGEFILE.gz');compress_trace(R/'reports/perf-v62-pilots-r2/guest-ram.bin',STORE/'v62-pilots-r2-RAM.gz')
if __name__=='__main__':main()
