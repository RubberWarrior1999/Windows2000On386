"""One bounded installed-source timing campaign after run21 functional gates."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT,R,admit,sha


def main():
    follow=OUT/'original-boot/run21/installed-msvcrt-functional-analysis.json'
    q=json.loads(follow.read_text());assert q['status']=='INSTALLED_CRT_CONTROLLED_FUNCTIONAL_THREADS_CODEFAULT_TF_NATIVE_PASS'
    assert q['system_DLLs_unchanged'] and q['native_certificate_valid'] and q['prerequisite_proofs_and_wrapper_bound']
    parent=OUT/'original-boot/run21/build.json';b=json.loads(parent.read_text())
    from inspect_archived_files_v67 import CASReader,ArchivedFAT
    from qualified_working_seed_v67 import read
    _,seed=read();fs=ArchivedFAT(CASReader(seed['manifest']))
    try:
        for name in ['/B67M222.BIN','/B67M223.BIN','/B67J222.BIN','/B67J223.BIN']:assert name not in fs.files
    finally:fs.close()
    out=OUT/'installed-msvcrt-timing';assert not out.exists();admit(8<<20);out.mkdir()
    source=Path(b['source']);assert sha(source)==b['source_sha256'];text=source.read_text()
    prefix=text[:text.index('static DWORD baseline')]
    core=prefix+'static DWORD last_cw[4],last_sw[4];\n'+text[text.index('static DWORD fnv'):text.index('static BOOL stack_domain')]+text[text.index('static BOOL privilege'):text.index('void WINAPI start')]
    assert core.count('0x67c7f021')==1;core=core.replace('0x67c7f021','0x67c02201')
    before='r[7]=GetTickCount();r[31]';after='r[7]=GetTickCount();for(i=0;i<4;i++){r[8+i]=last_cw[i];r[12+i]=last_sw[i];}r[31]'
    assert core.count(before)==1;core=core.replace(before,after)
    hp=R/'installed_msvcrt_timing_core_v67.h';assert not hp.exists();hp.write_text(core)
    src=R/'guest_installed_msvcrt_timing_v67.c'
    compiled=build(src,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-Xlinker','--stack','-Xlinker','2097152,65536'])
    cc=Path(compiled['arguments'][0]);output=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={s.split()[-1]:int(s.split()[0],16) for s in output.splitlines() if len(s.split())==3}
    assert not any('handler' in s or 'capture_mapper' in s or 'fault_worker' in s for s in symbols)
    b.update(compiled)
    for key,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows')]:b[key]=symbols[symbol]
    for w in b['additional_live_windows']:w['phase_bytes']={str(p):w['phase_bytes']['2'] for p in [6,1,2,3]}
    for key in ['configuration_receipt','configuration_receipt_SHA256','expected_disk_SHA256','startup','functional_analyzer_source','functional_analyzer_source_SHA256','activation_state',
                'durable_journal','journal_max_records','variants','direct_cases_per_variant','public_API_cases_per_variant','concurrent_threads_per_variant','calls_per_thread','repair_cases_per_variant',
                'prelaunch_new_journal_absent','prelaunch_installed_system_DLL_exact']:
        b.pop(key,None)
    b.update(expected_phases=[6,1,2,6,1,3],power_transition_phases=[2,3],has_timed_work=True,quiet_checkpoint_phases=[6],
             wall_budget_seconds=10800,prepared_only=True,timing_measurements=True,
             source_headers=[dict(path=str(p),SHA256=sha(p)) for p in [hp,R/'installed_msvcrt_bytes_v67.h']],
             additional_record_tables=[dict(key='installed_api_records',VA=symbols['_v67_installed_cost_rows'],count=84)],
             prerequisite_functional=str(follow),prerequisite_functional_SHA256=sha(follow),
             finite_matrix='Each actual installed API _controlfp/_control87: loads16384/65536/262144; six AA plus three ABBA/three BAAB per load, cold and native warm process. All observations retained; no rerun for favorable results.',
             loads=[16384,65536,262144],durable_journals=['/B67J222.BIN','/B67J223.BIN'],expected_new_markers=['/B67M222.BIN','/B67M223.BIN'],
             journal_max_records_per_boot=75,full_module_residency_requested=['consumer code/r','installed MSVCRT code/r','kernel32 code/r','ntdll code/r'],
             source_timing_core_derived_from=str(source),source_timing_core_derived_SHA256=sha(source),
             no_breakpoints_or_TF_in_timing=True,
             coverage_scope='One finite two-boot real installed CRT API cost matrix. Same public function and indirect callsite per API, live native x87 CW/status, pinned modules and high priority restored. Code patch only within owned process; no System32 file modification or global integration.',
             decision='Fixed AA/ABBA/BAAB and crossboot interval policy. A timing pass alone never admits system integration; reject if no reproducible gain or useful byte reduction.',
             actual_file_or_page_reduction_bytes=0,old_private_offsets_costs_or_admission_transferred=False,
             global_optimization_admitted=False)
    (out/'guest-source.c').write_bytes(src.read_bytes());(out/'core-header.h').write_bytes(hp.read_bytes())
    (out/'build.json').write_text(json.dumps(b,indent=2));print('INSTALLED_CRT_FINITE_TIMING_PREPARED_NOT_EXECUTED',b['exe_sha256']);return b


if __name__=='__main__':main()
