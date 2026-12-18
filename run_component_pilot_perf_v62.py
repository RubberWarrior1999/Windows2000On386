"""Independent hidden Windows component validation, never installs a system DLL."""
import json,shutil,time
from perf_storage_v59 import R,OUT as STORE,materialize,sha,pack,compress_trace
from run_persistence_v60 import binaries
import recover_windows_v57x as rec
from boot_profiles_v58 import run
OUT=R/'reports/performance-v62'
def main():
    case=STORE/'windows/v62-component-pilot';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir()
    source=STORE/'windows/v60-native-aligned/vm';clone=materialize(STORE/'v60-native-aligned-disk-CAS.json',vm/'disk.img');shutil.copyfile(source/'86box.cfg',vm/'86box.cfg');shutil.copytree(source/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    before=binaries(vm/'disk.img');assert before['/WINNT.1/SYSTEM32/NTDLL.DLL']=='6ae6e14a32055a951e687afbf55478da3c8cb9ced95850186132e6247b898e5f'
    fs=rec.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    probe=OUT/'component-pilot/component-pilot.exe';manifest=json.loads((probe.parent/'build.json').read_text());assert sha(probe)==manifest['exe_sha256']
    change=rec.install(vm/'disk.img',startup,probe.read_bytes());(case/'plan.json').write_text(json.dumps(dict(clone=clone,config_SHA256=sha(vm/'86box.cfg'),probe=manifest,startup_change=change,no_system_DLL_replaced=True,production_promoted=False),indent=2));began=time.time()
    run(case,vm,'perf-v62-component-pilot',1200,900);result=json.loads((case/'result.json').read_text())
    if not result.get('stopped_snapshot'):return
    after=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:logs={p:fs.content(p).decode(errors='replace') for p in ['/B62SD.TXT'] if p in fs.files};(case/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    report=dict(host_elapsed=time.time()-began,logs=logs,system_binary_changes=[dict(path=p,before=before.get(p),after=after.get(p)) for p in sorted(set(before)|set(after)) if before.get(p)!=after.get(p)],all_4844_system_binaries_unchanged=before==after,component_only=True,performance_AB=False,global_entry_certificate=False,production_promoted=False)
    (case/'component.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True)
    pack(vm/'disk.img',STORE/'storage/objects',STORE/'v62-component-pilot-disk-CAS.json');compress_trace(case/'PAGEFILE.raw',STORE/'v62-component-pilot-PAGEFILE.gz');compress_trace(R/'reports/perf-v62-component-pilot/guest-ram.bin',STORE/'v62-component-pilot-RAM.gz')
if __name__=='__main__':main()
