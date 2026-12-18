"""Longer ordinary boot from a closed trace copy; preserve the first attempt."""
import hashlib,json,shutil
from run_sfc_trace_v59 import rec,observer,TRACE,OUT,sha,run
from prepare_movzx_windows_v47 import locked_copy

def main():
    previous=OUT/'windows/am386-sfc-trace-r2';case=OUT/'windows/am386-sfc-trace-long';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir()
    manifest=json.loads((TRACE/'manifest.json').read_text());assert json.loads((TRACE/'tests.json').read_text())['output_SHA256']==sha(TRACE/'sfc.dll')
    identity=locked_copy(previous/'vm/disk.img',vm/'disk.img');shutil.copyfile(previous/'vm/86box.cfg',vm/'86box.cfg');shutil.copytree(previous/'vm/nvr',vm/'nvr')
    fs=rec.FAT16(vm/'disk.img')
    try:
        initial={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/SFC.DLL']}
        assert initial['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e';assert initial['/WINNT.1/SYSTEM32/SFC.DLL']==manifest['output_SHA256']
    finally:fs.close()
    (case/'plan.json').write_text(json.dumps(dict(source_disk=str(previous/'vm/disk.img'),source_SHA256=identity,initial=initial,config_SHA256=sha(vm/'86box.cfg'),native_SFC_policy_retained=True,forced_scan=False,ISO_attached=False,protected_changed=False,source_closed_snapshot_is_not_clean_shutdown=True),indent=2))
    original=rec.summary;rec.summary=observer(manifest)
    try:run(case,vm,'perf-v59-am386-sfc-trace-long',2400,2100)
    finally:rec.summary=original
    fs=rec.FAT16(vm/'disk.img')
    try:result={'files':{p:hashlib.sha256(fs.content(p)).hexdigest() for p in initial},'logs':{p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT'] if p in fs.files}}
    finally:fs.close()
    (case/'final-disk.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main()
