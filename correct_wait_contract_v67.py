"""Correct a harness-only WaitAll predicate; preserve every earlier artifact."""
import json, subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    folder=OUT/'reference-stress'
    previous=json.loads((folder/'build.json').read_text())
    saved=folder/'build-executed-r3.json'
    assert not saved.exists()
    saved.write_text(json.dumps(previous,indent=2))
    header=(R/'reference_threads_v67.h').read_text()
    assert header.count('if(wait!=WAIT_OBJECT_0)failures++;')==1
    header=header.replace('if(wait!=WAIT_OBJECT_0)failures++;',
        '/* WaitAll success spans all nCount success statuses, not only zero. */\n    if(wait-WAIT_OBJECT_0>=4)failures++;')
    header_path=R/'reference_threads_v67_r4.h';assert not header_path.exists();header_path.write_text(header)
    source=Path(previous['source']).read_text().replace('"reference_threads_v67.h"','"reference_threads_v67_r4.h"')
    src=R/'guest_reference_stress_v67_r4.c';assert not src.exists();src.write_text(source)
    compiled=build(src,folder/'probe-wait-contract-r4.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    cc=Path(compiled['arguments'][0])
    nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3}
    previous.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:previous[field]=symbols[symbol]
    previous['source_headers']=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['stability_reference_v67.h','reference_threads_v67_r4.h','guest_storage_integrity_v66.c','native_boot_check_v66.h']]
    previous['wait_all_success_predicate']='unsigned(status - WAIT_OBJECT_0) < nCount'
    (folder/'build.json').write_text(json.dumps(previous,indent=2))
    cp=json.loads((OUT/'original-boot/run04/checkpoint-1.json').read_text());d=cp['thread_and_file_diagnostics']
    assert 0<=d[24]<4 and d[32:36]==[0]*4 and d[40:44]==[0]*4 and d[44:48]==[65536]*4
    assert all((0<=v<4)==(v in [0,1,2,3]) for v in [0,1,2,3,4,128,131,258,0xffffffff])
    finding=dict(status='HARNESS_FALSE_FAILURE_CONFIRMED',source='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects',recorded_status=d[24],nCount=4,wait_all=True,individual_waits=d[32:36],thread_exit_codes=d[40:44],iterations=d[44:48],original_artifacts_unchanged=True,prolonged_stability_completed=False,msvcrt_run03_exit96_reclassification='Compatible with the same faulty predicate, but exact WaitAll status was not recorded there; not proven',system_regression_demonstrated=False)
    (OUT/'wait-all-contract-finding.json').write_text(json.dumps(finding,indent=2))
    (OUT/'ESPERA-CONJUNTA-ES.md').write_text('La devolución 3 de WaitForMultipleObjects(4, ..., TRUE, ...) pertenece al intervalo de éxito documentado. Los cuatro hilos completaron 65536 iteraciones y terminaron con código cero; sus esperas individuales devolvieron cero. El ensayo r3 exigía indebidamente retorno cero y produjo un falso fallo. Los resultados y certificados originales se conservan sin alteración. La corrección r4 sólo modifica el predicado del ensayo. No acredita aún la fase prolongada ni permite reinterpretar el código 96 de MSVCRT como un éxito probado, porque allí no se registró el retorno exacto.\n',encoding='utf-8')
    print('WAIT_ALL_HARNESS_FIXED_BUILD',previous['exe_sha256'],flush=True)

if __name__=='__main__':main()
