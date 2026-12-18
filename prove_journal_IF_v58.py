"""Source-bound IF invariant for work-frame helpers, not a fault certificate."""
import json,hashlib
from recover_windows_v57x import R
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency
def main():
    z=dependency('z3');cs=dependency('capstone');import rewrite_blocks_386 as compiler
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    audit=json.loads((OUT/'atomics/reachable-contracts.json').read_text());plans=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text())['direct_privileged_backend']['selected'];rows=[]
    mask=compiler.d.FLAGS;assert mask&0x200==0
    entry,work,captured=z.BitVecs('entry_flags work_flags captured_arithmetic_flags',32)
    s=z.Solver();s.add((work&0x200)==(entry&0x200));assert s.check()==z.sat
    merged=(work&~mask)|(captured&mask);s.add((merged&0x200)!=(entry&0x200));assert s.check()==z.unsat
    (OUT/'atomics/journal-IF-induction.smt2').write_text(s.to_smt2())
    for record in audit['rows']:
        if record['IF']['preserved_on_all_modeled_normal_exits']:continue
        p=plans[record['index']];body=compiler.compile_block(p,p['thunk_rva']);assert isinstance(body,bytes) and body==bytes.fromhex(p['thunk_bytes'])
        ops=list(md.disasm(body,p['thunk_rva']));writes=[];commits=[]
        for n,i in enumerate(ops):
            if not i.operands or i.operands[0].type!=cs.x86_const.X86_OP_MEM:continue
            op=i.operands[0];m=op.mem
            if i.reg_name(m.base)!='ebp' or m.index or not op.access&cs.CS_AC_WRITE:continue
            if m.disp==-4:
                assert op.size==4 and i.mnemonic in ['and','or'],i.op_str
                if i.mnemonic=='and':assert i.operands[1].type==cs.x86_const.X86_OP_IMM and i.operands[1].imm&0xffffffff==(~mask)&0xffffffff
                else:
                    assert i.op_str.endswith(', eax') and n>=2
                    before=ops[n-2];assert before.mnemonic=='and' and before.op_str.startswith('eax, ') and before.operands[1].imm==mask
                writes.append(dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str))
            if m.disp==32:
                assert i.mnemonic=='mov' and i.op_str.endswith(', eax')
                assert ops[n-1].mnemonic=='mov' and ops[n-1].op_str=='eax, dword ptr [ebp - 4]'
                commits.append(i.address)
        assert body.startswith(bytes.fromhex('6a006a009cfa6089e5')) and commits
        # The compiler's initial nine-DWORD frame copy carries saved flags from
        # EBP+32 to EBP-4. It is a conditional, nonalias, fault-free invariant.
        copy=bytes.fromhex('89ee8d7ddcb909000000f3a5');assert body.count(copy)==1
        rows.append(dict(site_RVA=p['rva'],helper_RVA=p['thunk_rva'],exact_regeneration=True,helper_sha256=hashlib.sha256(body).hexdigest(),work_flag_writes=writes,normal_commit_RVAs=commits,
          IF_merge_invariant='UNSAT',scope='Entry through helper start, successful initial frame copy, no operand/scratch alias, no asynchronous corruption; normal commit/cold restore only',
          all_exception_paths_certified=False,stack_result_certified=False,atomicity_certified=False))
    result=dict(status='EXACT_REGENERATION_AND_CONDITIONAL_IF_INVARIANT',helpers=len(rows),rows=rows,source_sha256=hashlib.sha256((R/'rewrite_blocks_386.py').read_bytes()).hexdigest(),normal_stack_or_exception_proof=False,MDL_elimination_approved=False)
    (OUT/'atomics/journal-IF.json').write_text(json.dumps(result,indent=2));print('JOURNAL IF',len(rows),'exact regenerations; inductive IF invariant only',flush=True)
if __name__=='__main__':main()
