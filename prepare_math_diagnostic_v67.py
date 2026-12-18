"""Prepare one original-only diagnostic after run10; no timing or alternatives."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT, R


def main(compiled=None):
    folder = OUT/'math-diagnostic'
    source = R/'guest_math_diagnostic_v67.c'
    if compiled is None:
        folder.mkdir(exist_ok=False)
        result = build(source,folder/'probe.exe',[
            '-lkernel32','-ladvapi32','-luser32','-Xlinker','--stack','-Xlinker','2097152,65536'])
    else:
        from v67_common import sha
        assert not (folder/'build.json').exists()
        assert compiled['source']==str(source) and compiled['source_sha256']==sha(source)
        assert compiled['executable']==str(folder/'probe.exe') and compiled['exe_sha256']==sha(folder/'probe.exe')
        result=compiled
    nm = Path(result['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    output = subprocess.run([str(nm),'--defined-only',result['executable']],
                            capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols = {s.split()[-1]:int(s.split()[0],16) for s in output.splitlines() if len(s.split())==3}
    parent = json.loads((OUT/'original-boot/run10/build.json').read_text())
    windows = [dict(name='original-remainder'+str(divisor),VA=0x7c570000+rva,
                    phase_bytes={str(p):code for p in [2,3]})
               for divisor,rva,code in [(10,0x4d922,'8bd06bd2f603da4883f808'),
                                         (100,0x4d8a6,'8bc86bc99c03d983f803')]]
    result.update(family='public-api-diagnostic',
                  fields=['id','kind','n','mismatches']+['field'+str(i) for i in range(4,31)]+['record_crc'],
                  phase_VA=symbols['_v66_phase'],ready_VA=symbols['_v67_ready'],rows_VA=symbols['_v66_rows'],
                  extra_files=[],source_headers=[],owned_process_names=['b43probe.exe'],
                  readiness_magic=0x67c0ffee,expected_phases=[2,3],power_transition_phases=[3],
                  has_timed_work=False,diagnostic_continue_on_error=True,wall_budget_seconds=2400,
                  kernel_live_windows=json.loads((R/'reports/performance-v66/boot-timer200/build.json').read_text())['kernel_live_windows'],additional_live_windows=windows,
                  expected_timer_period=200,source_reference_SHA256=parent['source_reference_SHA256'],
                  prepared_only=True,system_DLLs_modified=False,code_alternatives_applied=False,
                  reason='run10 exited without an exact exit status or checkpoint. Separate original-only diagnostic records durable call stages, exact wait/thread status, first-hit domain witnesses and exceptions.',
                  durable_journal='/B67MDIAG.BIN',journal_record_bytes=128,
                  journal_max_normal_records=79,journal_max_normal_logical_bytes=10112,
                  coverage_scope='One-shot witness per site with case index; not complete frequency counting, paired timings or equivalence admission',
                  production_promoted=False)
    (folder/'build.json').write_text(json.dumps(result,indent=2))
    print('MATH_DIAGNOSTIC_PREPARED_NOT_EXECUTED',result['exe_sha256'],flush=True)


if __name__=='__main__':
    main()
