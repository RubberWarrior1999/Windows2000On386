"""Execute the actual appended selector in CPL3, relocation and RX rollback."""
import json
import direct_386_backend as d
import test_interlocked_v34 as lab


def main():
    row=json.loads((d.R/'installer-v47/movzx.json').read_text())
    assert d.sha(d.Path(row['path']).read_bytes())==row['sha256']
    lab.NT=row['ntdll_selection'];lab.NR=d.Path(lab.NT['path']).read_bytes()
    counts={};count=0
    for base in (row['original_base'],0x50000000,0x61000000):
        for family in (0,3,4,5,6,15):
            for cpus in (0,1,2,4):
                lab.selector(row,base,family,cpus);count+=1
        for failure in ('initial','restore'):
            for corrupt in (None,'opcode','proof'):
                lab.selector(row,base,failure=failure,corrupt=corrupt);count+=1
        for corrupt in ('opcode','proof'):
            lab.selector(row,base,corrupt=corrupt);count+=1
        lab.selector(row,base,bad_identity=True);count+=1
        counts[hex(base)]=33
    report=dict(status='PASS',cases=count,per_base=counts,actual_final_PE_bytes=True,
                actual_CPL3=True,CPU_modes=[0,3,4,5,6,15],processor_counts=[0,1,2,4],
                all_GPR_EFLAGS_and_stack_preserved=True,relocation=True,
                NtProtect_failure_and_restore_rollback=True,source_and_proof_tamper_fail_closed=True,
                foreign_NTDLL_fail_closed=True,one_time_state_reentry=True,
                original_code_preserved_for_486_and_higher=True,
                modeled_NtProtect_and_NTDLL_mode=True,Windows_boot_not_claimed=True)
    dest=d.R/'reports/movzx-v47/selector-tests.json';dest.write_text(json.dumps(report,indent=2)+'\n')
    print('SELECTOR PASS',count,'cases')


if __name__=='__main__':main()
