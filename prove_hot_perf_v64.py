"""Endpoint lemmas and permanent counterexamples, not memory certificates."""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from atomic_contracts_v60 import flags
OUT=R/'reports/performance-v64'

def prove(name,clauses,expected,scope):
    z=dependency('z3');s=z.Solver();s.set(timeout=5000);s.add(*clauses);answer=str(s.check());assert answer==expected,(name,answer)
    raw=s.to_smt2().encode();digest=hashlib.sha256(raw).hexdigest();p=OUT/'proofs';p.mkdir(exist_ok=True);(p/(digest+'.smt2')).write_bytes(raw)
    return dict(name=name,result=answer,query_SHA256=digest,scope=scope,counterexample=str(s.model()) if answer=='sat' else None,integration_approved=False)

def main():
    z=dependency('z3');m,oldflags,captured=z.BitVecs('old_memory saved_EFLAGS captured_EFLAGS',32);one=z.BitVecVal(1,32);mask=z.BitVecVal(0x8d5,32);rows=[]
    a=flags(z,m,one);b=flags(z,m,one);rows.append(prove('XADD_INC_vs_LOCK_ADD_flags',[z.Or(*[a[k]!=b[k] for k in a])],'unsat','Successful same-width abstract RMW; EAX is explicitly not compared. Memory/entry contracts separate.'))
    rows.append(prove('EAX_difference_before_HAL',[m+1!=one],'sat','Full intermediate EAX cannot be claimed equal; the actual HAL entry kills it.'))
    reginitial={r:z.BitVec('initial_'+r,32) for r in ['eax','ecx','edx','ebx','esp','ebp','esi','edi']};old=dict(reginitial);new=dict(reginitial);old['eax']=m+1;new['eax']=one
    # Exact HAL entry XOR EAX,EAX, then MOV AL,[ECX+1c]. No input EAX survives.
    irql=z.BitVec('mutex_old_IRQL',8);old['eax']=z.ZeroExt(24,irql);new['eax']=z.ZeroExt(24,irql)
    rows.append(prove('HAL_entry_full_register_convergence',[z.Or(*[old[r]!=new[r] for r in old])],'unsat','Same call target and ECX; convergence before first HAL memory access, ignoring XOR AF because architecturally undefined. CALL/IAT faults and code observers remain open.'))
    original=(oldflags&~mask)|(captured&mask);replacement=oldflags^((captured^oldflags)&mask)
    rows.append(prove('saved_flags_XOR_merge_all32',[original!=replacement],'unsat','All 32 saved bits including IF/DF/TF. Intermediate stack writes, residency and observers are separate.'))
    rows.append(prove('saved_flags_control_bits_unchanged',[((replacement^oldflags)&z.BitVecVal(0x700,32))!=0],'unsat','TF, IF, DF preserved by the arithmetic-flag merge.'))
    # Fixed linearization schedule: A increments, B increments, then A reads.
    initial=z.BitVec('counter_initial',32);memory_after_A=initial+1;memory_after_B=memory_after_A+1
    rows.append(prove('INC_then_load_return_race',[initial==0,memory_after_B!=memory_after_A],'sat','Two native atomic increments do not make the subsequent read the value returned by A at its linearization point.'))
    decrement=flags(z,m,one,True);decrement['CF']=flags(z,m,-one)['CF']
    for name,alt in [('ADD_minus_one',flags(z,m,-one)),('SUB_one',flags(z,m,one,True))]:
        rows.append(prove('decrement_'+name+'_flags',[z.Or(*[decrement[k]!=alt[k] for k in decrement])],'sat','AF or CF prevents dropping individual live-flag obligations.'))
    alt=flags(z,m,one,True);alt['CF']=z.Not(alt['CF']);rows.append(prove('decrement_SUB_CMC_flags',[z.Or(*[decrement[k]!=alt[k] for k in decrement])],'unsat','Return-value and memory contracts remain independent; this form is larger.'))
    reg=OUT/'hot-proofs.json';assert not reg.exists();reg.write_text(json.dumps(dict(proofs=rows,source_SHA256=sha(__file__),flag_model_SHA256=sha(R/'atomic_contracts_v60.py'),Z3=z.get_version_string(),production_promoted=False),indent=2));print('HOT_PROOFS',len(rows))

if __name__=='__main__':main()
