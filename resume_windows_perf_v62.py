"""Warm-disk continuation from the closed v60 aligned experiment, private only."""
import json,shutil,time
from perf_storage_v59 import R,OUT as STORE,materialize,sha,pack,compress_trace
from run_persistence_v60 import binaries
from recover_windows_v57x import FAT16
from boot_profiles_v58 import run
OUT=R/'reports/performance-v62'
def main():
    OUT.mkdir(exist_ok=True);case=STORE/'windows/v62-native-resume';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir();source=STORE/'windows/v60-native-aligned/vm';clone=materialize(STORE/'v60-native-aligned-disk-CAS.json',vm/'disk.img');shutil.copyfile(source/'86box.cfg',vm/'86box.cfg');shutil.copytree(source/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    before=binaries(vm/'disk.img');(case/'before-binaries.json').write_text(json.dumps(before,indent=2));assert before['/WINNT.1/SYSTEM32/SFC.DLL']=='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6';assert before['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    plan=dict(source=str(source),clone=clone,config_SHA256=sha(vm/'86box.cfg'),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},no_new_binary_installed=True,SFC_native=True,global_SFC_disable=False,ISO_attached=False,not_controlled_AB=True,scope='New cold boot from prior closed disk, not resume of saved RAM or a clean-shutdown cycle. Same v59 load program retained.');(case/'plan.json').write_text(json.dumps(plan,indent=2));(OUT/'windows-location.json').write_text(json.dumps(dict(case=str(case)),indent=2));began=time.time();run(case,vm,'perf-v62-native-resume',1500,1200);result=json.loads((case/'result.json').read_text())
    if not result.get('stopped_snapshot'):return
    after=binaries(vm/'disk.img');fs=FAT16(vm/'disk.img')
    try:
        logs={p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT'] if p in fs.files};(case/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    report=dict(host_elapsed=time.time()-began,binary_count=len(before),changes=[dict(path=p,before=before.get(p),after=after.get(p)) for p in sorted(set(before)|set(after)) if before.get(p)!=after.get(p)],logs=logs,clean_shutdown=False,production_promoted=False);(case/'persistence.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True)
    pack(vm/'disk.img',STORE/'storage/objects',STORE/'v62-native-resume-disk-CAS.json');compress_trace(case/'PAGEFILE.raw',STORE/'v62-native-resume-PAGEFILE.gz');compress_trace(R/'reports/perf-v62-native-resume/guest-ram.bin',STORE/'v62-native-resume-RAM.gz')
if __name__=='__main__':main()
