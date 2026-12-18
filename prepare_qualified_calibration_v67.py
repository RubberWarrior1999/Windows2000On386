"""Add a fixed calibration to the unexecuted post-repair reference campaign."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT,R,sha


def main():
    folder=OUT/'qualified-stability';path=folder/'build.json';prior=json.loads(path.read_text())
    assert prior['prepared_only'] and prior['marker_letter']=='J'
    assert sha(prior['source'])==prior['source_sha256']
    assert not (folder/'active-build.json').exists()
    saved=folder/'build-prepared-without-calibration.json';assert not saved.exists()
    saved.write_text(json.dumps(prior,indent=2))
    text=Path(prior['source']).read_text()
    anchor='#include "reference_qualified_v67.h"';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'\n#include "cpu_calibration_v67.h"')
    anchor='graphics();reference_threads();';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'v67_calibration();')
    source=R/'guest_qualified_reference_calibrated_v67.c';assert not source.exists();source.write_text(text)
    compiled=build(source,folder/'probe-calibrated-r2.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    nm=Path(compiled['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    data=subprocess.run([str(nm),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={s.split()[-1]:int(s.split()[0],16) for s in data.splitlines() if len(s.split())==3}
    result=dict(prior);result.update(compiled)
    for key,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),
                       ('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),
                       ('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:result[key]=symbols[symbol]
    result['source_headers'].append(dict(path=str(R/'cpu_calibration_v67.h'),SHA256=sha(R/'cpu_calibration_v67.h')))
    result.update(has_timed_work=True,quiet_checkpoint_phases=[],
                  additional_record_tables=[dict(key='calibration_records',symbol='_v67_calibration_rows',VA=symbols['_v67_calibration_rows'],count=8)],
                  calibration='Fixed six register-only LCG loops, three loads/two repetitions; record QPC, GetTickCount and process FILETIMEs. Optional ~MHz registry observation; no hardware/global timer modification.',
                  needs_controller_quiet_checkpoint_phase_support_before_launch=True,
                  calibration_is_not_candidate_performance_admission=True)
    path.write_text(json.dumps(result,indent=2));print('QUALIFIED_CALIBRATION_PREPARED_NOT_EXECUTED',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
