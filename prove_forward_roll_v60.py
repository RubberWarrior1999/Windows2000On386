"""Forward completion conceptual gates and decoded LEA synthesis, no OS patch."""
import hashlib,json,struct
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from perf_context_ssa_v59 import step,GPRS,FLAGS
z=dependency('z3');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
OUT=R/'reports/performance-v60/forward-roll-r2'

def query(name,pre,difference,expected,scope):
    f=z.Solver();f.add(pre);assert f.check()==z.sat
    s=z.Solver();s.set(timeout=10000);s.add(pre,difference);status=str(s.check());assert status==expected,(name,status);p=OUT/(name+'.smt2');p.write_text(s.to_smt2());return dict(name=name,status=status,query_SHA256=sha(p),feasible=True,counterexample=str(s.model()) if status=='sat' else None,scope=scope)

def execute(raw,registers,flags,side):
    ins=list(md.disasm(raw,0x1000));assert sum(i.size for i in ins)==len(raw)
    for i in ins:registers,flags=step(i,registers,flags,side)
    return registers,flags,[i.mnemonic+' '+i.op_str for i in ins]

def publication(complete_before_observer=False,external=False,second_fault=False):
    old=(1,2);new=(3,4);memory=[new[0],old[1]];trace=['store low32: 1 -> 3']
    if complete_before_observer and not external and not second_fault:
        memory[1]=new[1];trace+=['forward completion high32: 2 -> 4']
    elif second_fault:trace+=['high32 faults: completion cannot commit']
    observed=tuple(memory);trace+=['observer reads '+str(observed)]
    return dict(trace=trace,observed=observed,torn=observed not in [old,new],OS_implemented=False)

def main():
    OUT.mkdir(exist_ok=False);old,new=z.BitVecs('old64 new64',64);half=z.Concat(z.Extract(63,32,old),z.Extract(31,0,new));different=z.And(z.Extract(63,32,old)!=z.Extract(63,32,new),z.Extract(31,0,old)!=z.Extract(31,0,new));queries=[]
    queries.append(query('forward_completion_after_observation',different,z.And(half!=old,half!=new),'sat','A later successful completion does not erase a prior torn observation.'))
    queries.append(query('complete_before_cooperative_observation',different,z.Or(z.Concat(z.Extract(63,32,new),z.Extract(31,0,new))!=new),'unsat','Algebra after both stores only; assumes all observations excluded until completion, stable mapping and no fault. Not proof of those assumptions.'))
    high,low,expected,desired=z.BitVecs('memory_high memory_low expected_low desired_low',32)
    queries.append(query('equal_register_halves_not_memory_invariant',z.And(high!=expected,low==expected,desired!=low),z.If(z.And(high==expected,low==expected),desired,low)!=z.If(low==expected,desired,low),'sat','EDX==EAX can mean expected_hi==expected_lo; memory high remains independent. Full64 comparison fails, narrowed low comparison writes.'))
    versions=z.BitVec('changed_version',32)
    queries.append(query('ABA_32bit_publication_tag_loss',versions!=0,z.Concat(versions,low)!=z.Concat(z.BitVecVal(0,32),low),'sat','Pointer equality does not preserve the version field or lifetime protocol.'))
    scenarios={
        'ordinary_context_switch':publication(),
        'cooperative_finish_before_dispatch':publication(True),
        'external_observer_before_hook':publication(True,external=True),
        'page_or_permission_fault_second_half':publication(True,second_fault=True),
        'APC_or_debugger_before_completion':publication(),
    };assert scenarios['cooperative_finish_before_dispatch']['torn'] is False
    assert all(scenarios[k]['torn'] for k in scenarios if k!='cooperative_finish_before_dispatch')
    regs={r:z.BitVec('entry_'+r,32) for r in GPRS};flags={n:z.Bool('entry_'+n) for n in FLAGS};lea=[]
    for power in range(4):
        for disp in [-128,0,127,4096]:
            immediate=b'' if disp==0 else b'\x83\xc2'+bytes([disp&255]) if -128<=disp<=127 else b'\x81\xc2'+struct.pack('<I',disp&0xffffffff)
            raw=b'\x89\xca'+(b'\xc1\xe2'+bytes([power]) if power else b'')+b'\x01\xc2'+immediate
            mod=0 if disp==0 else 1 if -128<=disp<=127 else 2;sib=(power<<6)|8
            replacement=b'\x8d'+bytes([(mod<<6)|0x14,sib])+(bytes([disp&255]) if mod==1 else struct.pack('<I',disp&0xffffffff) if mod==2 else b'')
            a,fa,oldasm=execute(raw,dict(regs),dict(flags),'old');b,fb,newasm=execute(replacement,dict(regs),dict(flags),'new');name='LEA-s'+str(1<<power)+'-d'+str(disp).replace('-','minus')
            q=query(name,z.BoolVal(True),z.Or(*[a[r]!=b[r] for r in GPRS]),'unsat','Full GPRs equal for all 32-bit source values, modular overflow included. Six arithmetic flags excluded only by a separately proved liveness contract.')
            counter=query(name+'-flags-live',z.BoolVal(True),z.Or(*[fa[f]!=fb[f] for f in FLAGS]),'sat','Reject if arithmetic flags are observed before redefinition, including exceptions/APCs/debugger contexts.')
            lea.append(dict(original=raw.hex(),alternative=replacement.hex(),original_asm=oldasm,alternative_asm=newasm,bytes_saved=len(raw)-len(replacement),proof=q,flags_counterexample=counter,memory_accesses='None in this register-only calculation; LEA does not dereference.',RAS_memory_fault_or_entry_contract_closed=False,cycle_measurement=None,integration=False))
    report=dict(status='CONCEPTUAL_FORWARD_ROLL_NOT_CMPXCHG8B_EQUIVALENCE',verifier_SHA256=sha(__file__),queries=queries,scenarios=scenarios,LEA_synthesis=lea,synthetic_templates_not_corpus_sites=True,baseline_encoding='No redundant ADD0 or SHL0; signed byte immediates used when encodable. Not a global encoding optimum.',prioritize_native_locked_RMW=True,general_handler_retained=True,RAS_installed=False,CPU_costs_measured=False,external_cycle_estimates_35_40_45_used=False,space_certified=0,space_reused=0,scope='Small observation models and decoded arithmetic proofs, not an implementation or whole-system concurrency proof. The conditional completion result assumes the key exclusion properties; it does not establish them on Windows or 386 hardware.')
    (OUT/'result.json').write_text(json.dumps(report,indent=2));print('Forward-roll',len(queries),'queries;',len(scenarios),'observation cases;',len(lea),'decoded LEA alternatives; no integration')

if __name__=='__main__':main()
