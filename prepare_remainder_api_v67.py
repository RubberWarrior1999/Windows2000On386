"""Bind real API tests to the exact installed KERNEL32; no global DLL replacement."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    out=OUT/'remainder-api';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'reference-stress/build.json').read_text())
    text=Path(prior['source']).read_text()
    text=text.replace('#include "reference_threads_v67_r4.h"','#include "reference_threads_v67_r4.h"\n#include "remainder_api_v67.h"')
    text=text.replace('graphics();reference_threads();','graphics();reference_threads();math_campaign();')
    # The separate reference campaign carries ten minutes per boot. This
    # consumer adds one minute of application activity after its finite matrix.
    header=(R/'stability_reference_v67.h').read_text().replace('<600000','<60000')
    hp=R/'stability_remainder_v67.h';assert not hp.exists();hp.write_text(header)
    text=text.replace('"stability_reference_v67.h"','"stability_remainder_v67.h"')
    # Pin the additional published table before any calculation or checkpoint.
    text=text.replace('GetWindowsDirectoryA(w,260);drive=w[0];','GetWindowsDirectoryA(w,260);drive=w[0];if(!VirtualLock(v67_math_rows,sizeof(v67_math_rows)))failures++;')
    src=R/'guest_remainder_api_v67.c';assert not src.exists();src.write_text(text)
    compiled=build(src,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};prior.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:prior[field]=symbols[symbol]
    prior.update(additional_record_tables=[dict(key='remainder_api_records',VA=symbols['_v67_math_rows'],count=156)],has_timed_work=True,stability_guest_ms_per_boot=60000,finite_timing_matrix='3 candidates, 3 loads, 6 AA and 3 ABBA/3 BAAB per load',system_DLLs_modified=False,process_private_COW_only=True,coverage='Owned suspended worker with exact DR0/DR1 execution breakpoints; real API call, count and actual quotient/remainder witness',source_kernel32_SHA256='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6')
    prior['source_headers']=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['remainder_api_v67.h','stability_remainder_v67.h','reference_threads_v67_r4.h','guest_storage_integrity_v66.c','native_boot_check_v66.h']]
    (out/'build.json').write_text(json.dumps(prior,indent=2));print('REAL_REMAINDER_API_CAMPAIGN_BUILT',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
