"""Prepare one finite cost campaign only after native follow-up qualification."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT,R,admit,sha


def replace_once(text,before,after):
    assert text.count(before)==1,before
    return text.replace(before,after,1)


def main():
    follow=OUT/'original-boot/run19/native-after-math-analysis.json';f=json.loads(follow.read_text())
    assert f['status']=='NATIVE_FOLLOWUP_PASS_RETAINED_FUNCTIONAL_EVIDENCE'
    parent=OUT/'original-boot/run17/functional-result-with-host-certificate-limitation.json'
    a=json.loads(parent.read_text());assert a['all_three_variants_pass'] and a['system_DLLs_unchanged']
    from qualified_working_seed_v67 import read
    from inspect_archived_files_v67 import CASReader,ArchivedFAT
    _,seed=read();fs=ArchivedFAT(CASReader(seed['manifest']))
    try:
        for name in ['/B67M192.BIN','/B67M193.BIN','/B67J192.BIN','/B67J193.BIN']:assert name not in fs.files
    finally:fs.close()
    folder=OUT/'math-timing';assert not folder.exists();admit(8<<20);folder.mkdir()
    source=R/'guest_math_functional_v67.c';raw=source.read_text()
    core=raw[:raw.index('static LONG WINAPI handler')]+raw[raw.index('static BOOL privilege'):raw.index('void WINAPI start')]
    core_path=R/'math_timing_core_v67.h';assert not core_path.exists();core_path.write_text(core)
    original=R/'remainder_api_v67.h';text=original.read_text()
    matrix=text[text.index('static volatile DWORD math_sink'):text.index('static void math_campaign')]
    for before,after in [('math_sink','timing_sink'),('math_timed','time_date_calls'),('math_timing','run_date_matrix'),
                         ('math_base','base'),('math_returns[7]','returns[0]'),('math_expected[7]','expected[0]'),
                         ('math_patch(','patch('),('math_date(','date_case(')]:matrix=matrix.replace(before,after)
    matrix=replace_once(matrix,'QueryPerformanceCounter(&a);for(i=0;i<n;i++)',
                        'for(i=0;i<256;i++)out[i]=0xa5a5; a.QuadPart=0;b.QuadPart=0; if(!QueryPerformanceCounter(&a)){failures++;return 0;}for(i=0;i<n;i++)')
    matrix=replace_once(matrix,'QueryPerformanceCounter(&b);','if(!QueryPerformanceCounter(&b))failures++;')
    matrix=replace_once(matrix,'timing_sink=sum;r[at]',
                        'if(equal((BYTE*)out,(BYTE*)expected[0],512))r[5]|=1u<<((at-10)/5);else failures++; timing_sink=sum;r[at]')
    matrix=replace_once(matrix,'if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))failures++;',
                        'v67_math_rows[4][8]=oldclass;v67_math_rows[4][9]=oldpriority;v67_math_rows[4][10]=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS);v67_math_rows[4][11]=SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);if(!oldclass||oldpriority==THREAD_PRIORITY_ERROR_RETURN||!v67_math_rows[4][10]||!v67_math_rows[4][11]){failures++;goto done;}')
    matrix=replace_once(matrix,'   if(r[14+leg*5]!=returns[0]*sizes[level])failures++;\n  }\n }',
                        '   if(r[14+leg*5]!=returns[0]*sizes[level])failures++;\n  }\n  v67_math_rows[4][13]++;note(70,index-1,candidate,failures);\n }')
    matrix=replace_once(matrix,'patch(0);SetThreadPriority(GetCurrentThread(),oldpriority);SetPriorityClass(GetCurrentProcess(),oldclass);',
                        'if(!patch(0))failures++;v67_math_rows[4][12]=(SetThreadPriority(GetCurrentThread(),oldpriority)?1:0)|(SetPriorityClass(GetCurrentProcess(),oldclass)?2:0);if(v67_math_rows[4][12]!=3)failures++;')
    hp=R/'math_timing_matrix_v67.h';assert not hp.exists();hp.write_text(matrix)
    src=R/'guest_math_timing_v67.c';compiled=build(src,folder/'probe.exe',[
        '-lkernel32','-ladvapi32','-luser32','-Xlinker','--stack','-Xlinker','2097152,65536'])
    nm=Path(compiled['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    result=subprocess.run([str(nm),'--defined-only',compiled['executable']],capture_output=True,text=True,
                          check=True,creationflags=0x08000000).stdout
    symbols={s.split()[-1]:int(s.split()[0],16) for s in result.splitlines() if len(s.split())==3}
    assert not any('handler' in s or 'math_functional' in s for s in symbols),'No debug handler in the timing executable'
    b=json.loads((OUT/'original-boot/run17/build.json').read_text());b.update(compiled)
    for key,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows')]:b[key]=symbols[symbol]
    windows=b['additional_live_windows']
    for w in windows:w['phase_bytes']={str(p):w['phase_bytes']['2'] for p in [6,1,2,3]}
    for key in ['configuration_receipt','configuration_receipt_SHA256','expected_disk_SHA256','startup',
                'functional_analyzer_source','functional_analyzer_source_SHA256','activation_state',
                'durable_journal','journal_max_normal_records','journal_max_normal_logical_bytes',
                'cases_per_variant','variants','debugging','coverage_scope','original_diagnostic_evidence',
                'original_diagnostic_evidence_SHA256','first_step_instruction_lengths','reason']:
        b.pop(key,None)
    b.update(expected_phases=[6,1,2,6,1,3],power_transition_phases=[2,3],has_timed_work=True,
             quiet_checkpoint_phases=[6],wall_budget_seconds=10800,prepared_only=True,
             timing_measurements=True,code_alternatives_applied=True,system_DLLs_modified=False,
             additional_record_tables=[dict(key='remainder_api_records',VA=symbols['_v67_math_rows'],count=84)],
             source_headers=[dict(path=str(p),SHA256=sha(p)) for p in [core_path,hp,source,original]],
             prerequisite_functional=str(parent),prerequisite_functional_SHA256=sha(parent),
             prerequisite_native_followup=str(follow),prerequisite_native_followup_SHA256=sha(follow),
             finite_matrix='Each candidate individually: three loads256/1024/4096; six AA plus three ABBA/three BAAB at each load, cold and native warm process',
             durable_journals=['/B67J192.BIN','/B67J193.BIN'],
             expected_new_markers=['/B67M192.BIN','/B67M193.BIN'],
             journal_record_bytes=128,journal_max_records_per_boot=75,
             full_module_residency_requested=['consumer code/r sections','kernel32 code/r sections','ntdll code/r sections'],
             source_timing_matrix_derived_from=str(original),source_timing_matrix_derived_SHA256=sha(original),
             no_breakpoints_or_TF_in_timing=True,
             scope='Finite matched cost campaign after retained real functional/debug evidence. Performance gate only: no system-wide admission, injected-fault or concurrent runtime certification.',
             global_optimization_admitted=False)
    (folder/'build.json').write_text(json.dumps(b,indent=2));print('FINITE_MATH_TIMING_PREPARED_NOT_EXECUTED',b['exe_sha256'])


if __name__=='__main__':main()
