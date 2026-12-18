"""Prepare one finite functional campaign; no timing matrix or integration."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
from v67_common import OUT,R,admit,sha


def main():
    folder=OUT/'math-functional'
    assert not folder.exists(),'Preserve previous preparation; do not overwrite evidence'
    admit(8<<20)
    folder.mkdir()
    source=R/'guest_math_functional_v67.c'
    result=build(source,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32',
                 '-Xlinker','--stack','-Xlinker','2097152,65536'])
    nm=Path(result['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    output=subprocess.run([str(nm),'--defined-only',result['executable']],capture_output=True,
                          text=True,check=True,creationflags=0x08000000).stdout
    symbols={s.split()[-1]:int(s.split()[0],16) for s in output.splitlines() if len(s.split())==3}
    parent=json.loads((OUT/'original-boot/run12/build.json').read_text())
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    pairs=[(10,0x4d922,'8bd06bd2f603da4883f808','29da8d1c1383e80183f808'),
           (100,0x4d8a6,'8bc86bc99c03d983f803','89d129d98d5a0083f803')]
    windows=[];first_steps=[]
    for divisor,rva,old,new in pairs:
        assert len(bytes.fromhex(old))==len(bytes.fromhex(new))
        first_steps.append(dict(divisor=divisor,original_first=next(md.disasm(bytes.fromhex(old),rva)).size,
                                alternative_first=next(md.disasm(bytes.fromhex(new),rva)).size))
        assert first_steps[-1]['original_first']==first_steps[-1]['alternative_first']==2
        windows.append(dict(name='remainder'+str(divisor),VA=0x7c570000+rva,
                       phase_bytes={'2':old,'4':new if divisor==10 else old,
                                    '5':new if divisor==100 else old,'3':old}))
    result.update(family='public-api-diagnostic',
                  fields=['id','kind','n','mismatches']+['field'+str(i) for i in range(4,31)]+['record_crc'],
                  phase_VA=symbols['_v66_phase'],ready_VA=symbols['_v67_ready'],rows_VA=symbols['_v66_rows'],
                  extra_files=[],source_headers=[],owned_process_names=['b43probe.exe'],
                  readiness_magic=0x67c0ffee,expected_phases=[2,4,5,3],power_transition_phases=[3],
                  has_timed_work=False,diagnostic_continue_on_error=True,wall_budget_seconds=3000,
                  kernel_live_windows=parent['kernel_live_windows'],additional_live_windows=windows,
                  expected_timer_period=200,source_reference_SHA256=parent['source_reference_SHA256'],
                  prepared_only=True,system_DLLs_modified=False,code_alternatives_applied=True,
                  timing_measurements=False,global_optimization_admitted=False,
                  durable_journal='/B67MFUNC.BIN',journal_record_bytes=128,
                  journal_max_normal_records=239,journal_max_normal_logical_bytes=30592,
                  cases_per_variant=38,variants=[0,1,2],candidates_combined=False,
                  debugging='One-shot DR0/DR1 entries, then TF over the first instruction only; no repeated RF breakpoint counting',
                  coverage_scope='Single cold process, 38 real API calls per variant including37 bounded cases and warm case7. No frequency, profitability, fault recovery or system integration claim.',
                  original_diagnostic_evidence=str(OUT/'original-boot/run12/math-diagnostic-analysis.json'),
                  original_diagnostic_evidence_SHA256=sha(OUT/'original-boot/run12/math-diagnostic-analysis.json'),
                  first_step_instruction_lengths=first_steps)
    (folder/'build.json').write_text(json.dumps(result,indent=2))
    print('MATH_FUNCTIONAL_PREPARED_NOT_EXECUTED',result['exe_sha256'],flush=True)
    return result


if __name__=='__main__':main()
