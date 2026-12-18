"""Bind new finite API trials to the qualified FAT correction, same OS images."""
import json,sys
from qualified_working_seed_v67 import read
from v67_common import OUT
import activate_campaign_v67 as activate

def main(name):
    assert name in ['msvcrt-r2','crypto-public','remainder-api','math-diagnostic','math-functional','math-timing','installed-msvcrt-functional','installed-msvcrt-timing','qualified-stability','prefetch-diagnostic','waitstate-control','cpu-dx2','cpu-dx4','cpu-am5x86-133','cpu-am5x86-160']
    path,seed=read();build_path=OUT/name/'build.json';build=json.loads(build_path.read_text());build.update(working_reference_descriptor=str(path),working_reference_disk_SHA256=seed['disk_SHA256'],storage_correction_separate_from_code_optimization=True);build_path.write_text(json.dumps(build,indent=2))
    if name=='math-timing':
        from pathlib import Path
        from recover_windows_v57x import FAT16
        from v67_common import WORK,sha
        assert sha(build['prerequisite_native_followup'])==build['prerequisite_native_followup_SHA256']
        assert json.loads(Path(build['prerequisite_native_followup']).read_text())['status']=='NATIVE_FOLLOWUP_PASS_RETAINED_FUNCTIONAL_EVIDENCE'
        fs=FAT16(WORK/'disk.img')
        try:
            for marker in build['expected_new_markers']+build['durable_journals']:assert marker not in fs.files
        finally:fs.close()
    elif name=='installed-msvcrt-timing':
        import hashlib
        from pathlib import Path
        from recover_windows_v57x import FAT16
        from v67_common import WORK,sha
        assert sha(build['prerequisite_functional'])==build['prerequisite_functional_SHA256']
        assert json.loads(Path(build['prerequisite_functional']).read_text())['status']=='INSTALLED_CRT_CONTROLLED_FUNCTIONAL_THREADS_CODEFAULT_TF_NATIVE_PASS'
        assert not build['extra_files'] and not build['global_optimization_admitted']
        fs=FAT16(WORK/'disk.img')
        try:
            for marker in build['expected_new_markers']+build['durable_journals']:assert marker not in fs.files
            assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')).hexdigest()==build['installed_source_SHA256']
        finally:fs.close()
    activate.REFERENCE_SHA=seed['disk_SHA256'];activate.main(name)
    active_path=OUT/name/'active-build.json';active=json.loads(active_path.read_text())
    active['prepared_only']=False;active['activation_state']='ACTIVATED_NOT_YET_STARTED'
    active.pop('original_prepared_not_executed',None)
    active_path.write_text(json.dumps(active,indent=2))

if __name__=='__main__':main(sys.argv[1])
