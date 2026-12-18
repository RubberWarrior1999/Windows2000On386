"""Separate full intermediate flags from actual masked helper return flags."""
import json
from perf_storage_v59 import R,OUT as OLD,sha
from portable_arithmetic_proofs_v56 import dependency
z=dependency('z3')
def main():
    out=R/'reports/performance-v60/flags';out.mkdir(exist_ok=False);previous=json.loads((OLD/'atomics/flag-elision-r2/result.json').read_text());saved,cmp=z.BitVecs('saved_EFLAGS CMP_result_defined_arithmetic',32);mask=0x8d5
    original_mid=((saved&0xfffffcff)&~mask)|(cmp&mask);new_mid=((saved&0xfffff9ff)&~mask)|(cmp&mask)
    old_return=(saved&~mask)|(original_mid&mask);new_return=(saved&~mask)|(new_mid&mask);proofs=[]
    for name,pre,delta,expected in [('normal_saved_return_all_DF_TF',z.BoolVal(True),old_return!=new_return,'unsat'),('intermediate_full_flags',z.BoolVal(True),original_mid!=new_mid,'sat'),('residual_stack_flags',z.BoolVal(True),original_mid!=new_mid,'sat')]:
        s=z.Solver();s.add(pre,delta);status=str(s.check());assert status==expected;p=out/(name+'.smt2');p.write_text(s.to_smt2());proofs.append(dict(name=name,status=status,SHA256=sha(p),model=str(s.model()) if status=='sat' else None))
    source=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';pe=dependency('pefile').PE(str(source));m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());rows=[]
    for row in previous['rows']:
        h=next(h for h in m['direct_privileged_backend']['selected'] if h['rva']==row['site_RVA']);body=pe.get_data(h['thunk_rva'],len(bytes.fromhex(h['thunk_bytes'])));assert body==bytes.fromhex(h['thunk_bytes']);p=pe.get_data(row['window_RVA'],11);assert p.hex()==row['original']
        rows.append(dict(site_RVA=row['site_RVA'],helper_RVA=h['thunk_rva'],helper_SHA256=__import__('hashlib').sha256(body).hexdigest(),window_RVA=row['window_RVA'],normal_masked_return_requires_TF_DF_zero=False,all_entry_TF_DF_zero_proved=False,open=['Actual incoming TF/DF and all direct/indirect entries','Saved stack slot, temporary PUSHFD slot and alias observers','Stack faults, instruction fetch faults and asynchronous context observations','Correct debugger operation on transformed code'],potential=11,certified=0,assigned=0,reused=0,integration=False))
    (out/'result.json').write_text(json.dumps(dict(status='NORMAL_RETURN_PRECONDITION_REFINED_MEMORY_CONTRACT_OPEN',source_SHA256=sha(source),proofs=proofs,rows=rows,scope='Exact original bytes checked; proof models the arithmetic mask update only, not complete helper CFG execution or all memory events. Does not prove incoming TF=DF=0. A full-state intermediate mismatch alone does not prove different normal-return flags.'),indent=2));print('MASKED RETURN independent of TF/DF; stack and exception observers remain OPEN')
if __name__=='__main__':main()
