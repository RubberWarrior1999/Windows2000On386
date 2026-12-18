"""Retry the prepared private clone; keep the failed-launch receipt intact."""
import hashlib,json
from run_sfc_trace_v59 import rec,observer,TRACE,OUT,R,sha,run

def main():
    case=OUT/'windows/am386-sfc-trace-r2';vm=case/'vm';attempt=case/'attempts/boot01';attempt.mkdir(parents=True,exist_ok=False)
    plan=json.loads((case/'plan.json').read_text());manifest=json.loads((TRACE/'manifest.json').read_text());tests=json.loads((TRACE/'tests.json').read_text())
    assert sha(vm/'86box.cfg')==plan['config_SHA256'];assert tests['output_SHA256']==sha(TRACE/'sfc.dll')==manifest['output_SHA256']
    fs=rec.FAT16(vm/'disk.img')
    try:
        assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/SFC.DLL')).hexdigest()==manifest['output_SHA256']
        assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')).hexdigest()==plan['kernel_initial_SHA256']
    finally:fs.close()
    original=rec.summary;rec.summary=observer(manifest)
    try:run(attempt,vm,'perf-v59-am386-sfc-trace-r2-boot01',900,600)
    finally:rec.summary=original
    fs=rec.FAT16(vm/'disk.img')
    try:result={'files':{p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/SFC.DLL']},'logs':{p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT'] if p in fs.files}}
    finally:fs.close()
    (attempt/'final-disk.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main()
