"""Prove cheap affine outputs before spending the budget on broad grammar."""
import itertools,time
import synth_x86_perf_v61 as e
original_search=e.search
def search(raw,seconds=1.5,max_candidates=512,max_extra_bytes=0):
    began=time.monotonic();goal=e.s.execute(raw);instructions=e.s.m.instructions(raw)
    if goal['events']:return dict(alternatives=[],status='MEMORY_BARRIER')
    suffix=bytes(instructions[-1].bytes) if instructions and instructions[-1].mnemonic in ['cmp','test'] else b''
    body=raw[:-len(suffix)] if suffix else raw;target=e.s.execute(body)
    active=[r for r in e.s.R if not e.z.is_true(e.z.simplify(target['regs'][r]==e.INITIAL['regs'][r]))]
    if 'esp' in active:return dict(alternatives=[],status='STACK_POINTER_CHANGE_BLOCKED')
    pieces=[bytes(i.bytes) for i in e.s.m.instructions(body)]
    # Enumerating every single deletion is not an opcode/mask template.
    # Every surviving proposal still needs all-output SMT proof.
    candidates={b''.join(pieces[:n]+pieces[n+1:])+suffix for n in range(len(pieces))};nodes=0;attempted_proof=False;found=[]
    if 1<=len(active)<=3:
        choices={r:e.affine_codes(target,r)[:4] for r in active}
        if all(choices.values()):
            for order in itertools.permutations(active):
                candidates.update(b''.join(parts)+suffix for parts in itertools.product(*(choices[r] for r in order)))
    signature=e.signature(goal)
    for code in sorted(candidates,key=lambda b:(len(b),b)):
        if code==raw or len(code)>len(raw)+max_extra_bytes:continue
        if nodes>=max_candidates or (time.monotonic()-began>seconds and attempted_proof):break
        nodes+=1
        try:
            state=e.s.execute(code)
            if state['events'] or e.signature(state)!=signature:continue
            attempted_proof=True;proof=e.prove(raw,code)
        except (ValueError,e.z.Z3Exception):continue
        if proof['proved']:found.append(dict(new=code.hex(),assembly=[i.mnemonic+' '+i.op_str for i in e.s.m.instructions(code)],bytes_saved=len(raw)-len(code),proof=proof,cycles=None,integration=False))
    elapsed=time.monotonic()-began
    if found:
        return dict(status='PRIORITY_REGISTER_PHASE_FOUND_MORE_SEARCH_DEFERRED',alternatives=found,nodes=nodes,seconds=elapsed,full_register_run_instructions=len(instructions),search_exhaustive=False,ISA='386',whole_function_contract=False,
                    initial_proof_floor='At most one matching proof after setup even if its soft wall budget expired; solver has its own timeout',soft_budget_overrun=max(0,elapsed-seconds))
    remaining=seconds-elapsed
    if remaining<=0 or nodes>=max_candidates:
        return dict(status='SETUP_OR_SEARCH_BUDGET_DEFERRED',alternatives=[],nodes=nodes,seconds=elapsed,full_register_run_instructions=len(instructions),search_exhaustive=False)
    result=original_search(raw,seconds=remaining,max_candidates=max_candidates-nodes,max_extra_bytes=max_extra_bytes)
    result.update(priority_phase_nodes=nodes,priority_phase_seconds=elapsed,seconds=time.monotonic()-began)
    if result['seconds']>=seconds:result['status']='BOUNDED_SEARCH_CHECKPOINT_NOT_EXHAUSTIVE'
    return result
def install():e.search=search
