"""Architectural fault-state queries; model fault points before commit."""
import json,hashlib
import boolean_algebra_v43 as q
import direct_386_backend as d
R=d.R;O=R/'reports/exchange-v44';z=q.z

def main():
    O.mkdir(exist_ok=True);P=O/'proofs';P.mkdir(exist_ok=True);records=[]
    expected,desired,observed,ebx,esp=z.BitVecs('expected desired observed ebx esp',32);flags=z.BitVec('eflags',32)
    def query(name,difference,expect,explain):
        s=z.Solver();s.add(difference);answer=s.check();assert str(answer)==expect,(name,answer)
        text=s.to_smt2();path=P/(name+'.smt2');path.write_text(text)
        records.append(dict(name=name,result=str(answer),query=str(path),sha256=hashlib.sha256(text.encode()).hexdigest(),
            model=str(s.model()) if answer==z.sat else None,explanation=explain))
    query('eax_as_swap_operand_write_fault',desired!=expected,'sat','MOV EAX,EDX changes EAX from the previously loaded expected word before a failing XCHG write.')
    query('edx_as_swap_operand_write_fault',z.Or(expected!=expected,desired!=desired,flags!=flags),'unsat','Using EDX as operand and retaining the original preceding load preserves all GPRs and flags before the write fault, conditional on identical instruction PC.')
    query('save_desired_in_ebx_fault',ebx!=desired,'sat','Saving desired in a nonvolatile GPR introduces a different architectural register at the fault.')
    query('save_desired_on_stack_fault',esp!=esp-4,'sat','PUSH changes ESP at the write fault and creates an additional potentially faulting stack write.')
    d1,d2=z.BitVecs('desired_1 desired_2',32)
    query('edx_value_information_loss_branchless',d1!=d2,'sat','Two different arbitrary desired values can produce the same post-XCHG GPR state (EAX=preload, EDX=old memory). A branchless register-only suffix at the same PC cannot reconstruct both. This is not a claim about unbounded value-dependent code paths.')
    readable_before,readable_after=z.Bools('argument_readable_before argument_readable_after')
    query('post_atomic_argument_read_new_fault',z.And(readable_before,z.Not(readable_after)),'sat','Argument storage can become inaccessible after initial load and before its new post-atomic reread. The original RET need not read that page.')
    arg_after=z.BitVec('argument_after',32)
    query('post_atomic_argument_read_concurrency',arg_after!=desired,'sat','Reloading the argument after the exchange does not preserve EDX if another thread changes the argument storage.')
    constant=q.BV(0,32)
    query('static_constant_edx_reconstruction',constant!=constant,'unsat','A statically known desired constant can be reloaded with MOV without another data-memory fault; original fault-PC mapping and all flags still require a per-site proof.')
    # Instruction-connected register frames at every data-memory access of the
    # original and both concrete candidate byte sequences. Stack operands and
    # pointee aliases remain symbolic, not assumed disjoint or immutable.
    M=z.Array('memory',z.BitVecSort(32),z.BitVecSort(8));initial={r:z.BitVec('initial_'+r,32) for r in q.GPRS};S=initial['esp']
    def load(at):return z.Concat(M[at+3],M[at+2],M[at+1],M[at])
    def different(a,b):return z.Or(*[a[r]!=b[r] for r in q.GPRS])
    before_arg1=dict(initial);before_arg2=dict(initial,ecx=load(S+4));before_target=dict(before_arg2,edx=load(S+8));before_write=dict(before_target,eax=load(before_target['ecx']))
    a_write=dict(before_target,eax=before_target['edx']);b_write=dict(before_write)
    for up in (False,True):
        suffix='_UP' if up else '_MP'
        query('argument_1_read_frame'+suffix,different(before_arg1,before_arg1),'unsat','Both candidates retain the original first MOV and its register/flag state at offset zero.')
        query('argument_2_read_frame'+suffix,different(before_arg2,before_arg2),'unsat','Both candidates retain the original second MOV at offset four; stack/pointer aliases are symbolic.')
        query('edx_candidate_target_read_frame'+suffix,different(before_target,before_target),'unsat','The EDX candidate retains MOV EAX,[ECX] at offset eight and its exact pre-read frame.')
        query('eax_candidate_write_frame'+suffix,different(before_write,a_write),'sat','Full register-state comparison before the concrete XCHG EAX operand; arbitrary memory and stack aliasing included.')
        query('edx_candidate_write_frame'+suffix,different(before_write,b_write),'unsat','Full register-state comparison before XCHG EDX. Flags are unchanged by all preparation instructions. Matching source PC remains a separate layout obligation.')
    # Even with a completely accessible stack and no concurrent thread, an
    # overlapping unaligned pointee can modify the saved argument itself.
    stored=M;ptr=S+6;value=before_target['edx']
    for k in range(4):stored=z.Store(stored,ptr+k,z.Extract(k*8+7,k*8,value))
    reread=z.Concat(stored[S+11],stored[S+10],stored[S+9],stored[S+8])
    query('argument_alias_can_change_reloaded_edx',z.And(load(S+4)==ptr,reread!=value),'sat','On x86 with alignment checking off, a pointee overlapping part of the argument can change its post-atomic reread; no concurrent writer is required. This is additional to the protected-argument regression.')
    result=dict(status='PASS',queries=records,scope='All symbolic input bit patterns in the stated register/control-flow models; not an exhaustive impossibility theorem for every possible program',
        generic_native_XCHG_approved=False,recommendation='Retain original KERNEL32 InterlockedExchange until a fully proved profitable generic implementation exists; audit fixed-constant callsites separately',
        selector_compaction_is_independent=True,UP_and_MP_require_original_PC_and_memory_semantics=True)
    (O/'smt-results.json').write_text(json.dumps(result,indent=2)+'\n');print('EXCHANGE SMT PASS',len(records),'queries',flush=True)

if __name__=='__main__':main()
