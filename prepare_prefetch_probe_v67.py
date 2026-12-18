"""Prepare a short new clock-state question, without repeating the long stress."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from qualified_working_seed_v67 import read
from inspect_archived_files_v67 import CASReader,ArchivedFAT
from v67_common import OUT,R,sha


def main():
    folder=OUT/'prefetch-diagnostic';folder.mkdir(exist_ok=False)
    _,seed=read();fs=ArchivedFAT(CASReader(seed['manifest']))
    try:assert all(n not in fs.files for n in ['/B67T002.BIN','/B67T003.BIN','/B67TIO.BIN'])
    finally:fs.close()
    prior=json.loads((OUT/'qualified-stability/build.json').read_text())
    assert sha(prior['source'])==prior['source_sha256']
    st=(R/'stability_reference_v67.h').read_text();assert st.count('<600000')==1
    sh=R/'stability_prefetch_v67.h';assert not sh.exists();sh.write_text(st.replace('<600000','<10000'))
    th=R/'reference_prefetch_v67.h';assert not th.exists();text=(R/'reference_qualified_v67.h').read_text();assert text.count('B67JIO.BIN')==1;th.write_text(text.replace('B67JIO.BIN','B67TIO.BIN'))
    text=Path(prior['source']).read_text();assert text.count("p[6]='J'")==1
    text=text.replace("p[6]='J'","p[6]='T'").replace('"stability_reference_v67.h"','"stability_prefetch_v67.h"').replace('"reference_qualified_v67.h"','"reference_prefetch_v67.h"')
    source=R/'guest_prefetch_probe_v67.c';assert not source.exists();source.write_text(text)
    compiled=build(source,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    nm=Path(compiled['arguments'][0]).with_name('i686-w64-mingw32-nm.exe');s=subprocess.run([str(nm),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in s.splitlines() if len(r.split())==3};result=dict(prior);result.update(compiled)
    for key,name in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:result[key]=symbols[name]
    result['additional_record_tables'][0]['VA']=symbols['_v67_calibration_rows']
    result['source_headers']=[dict(path=str(p),SHA256=sha(p)) for p in [sh,th,R/'guest_storage_integrity_v66.c',R/'native_boot_check_v66.h',R/'cpu_calibration_v67.h']]
    result.update(marker_letter='T',independent_persistence_file='B67TIO.BIN',stability_guest_ms_per_boot=10000,
                  capture_emulator_prefetch=True,prepared_only=True,
                  reason_for_new_test='Run13 unpatched register loop slows after warm reset in all three guest clocks. Observe the pinned interpreter prefetch gate at existing coherent boundaries, with short smoke activity; no candidate code/timer/firmware changes.',
                  substantive_workload_changed=True,prolonged_stability_certification=False,
                  scope='New read-only emulator-state/clock diagnostic, not repetition of the accepted20-minute stability campaign or a performance admission')
    (folder/'build.json').write_text(json.dumps(result,indent=2));print('PREFETCH_PROBE_PREPARED_NOT_EXECUTED',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
