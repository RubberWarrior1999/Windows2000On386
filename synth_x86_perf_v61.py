"""Bounded expression-driven register synthesis, independent of CPU legality fixes."""
import collections,hashlib,json,time
import superopt_ssa_v55 as s
z=s.z;R=s.d.R;OUT=R/'reports/performance-v61';INITIAL=s.execute(b'')

def prove(old,new,live_flags=None,precondition=None):
    live=list(s.m.FLAGS if live_flags is None else live_flags);a=s.execute(old);b=s.execute(new)
    if a['events'] or b['events']:return dict(proved=False,reason='MEMORY_EVENT_CONTRACT_REQUIRED')
    if (a['undefined']|b['undefined'])&set(live):return dict(proved=False,reason='LIVE_UNDEFINED_FLAGS')
    condition=z.BoolVal(True) if precondition is None else precondition;solver=z.Solver();solver.set(timeout=1000);solver.add(condition);feasible=solver.check()
    if feasible!=z.sat:return dict(proved=False,reason='INFEASIBLE_OR_UNKNOWN_PRECONDITION',feasible=str(feasible))
    solver.add(z.Or(*[a['regs'][r]!=b['regs'][r] for r in s.R],*[a['flags'][f]!=b['flags'][f] for f in live]));answer=str(solver.check());text=solver.to_smt2();payload=text.encode();digest=hashlib.sha256(payload).hexdigest();folder=OUT/'proofs-canonical';folder.mkdir(parents=True,exist_ok=True);p=folder/(digest+'.smt2')
    if not p.exists():p.write_bytes(payload)
    assert hashlib.sha256(p.read_bytes()).hexdigest()==digest
    return dict(proved=answer=='unsat',result=answer,precondition=condition.sexpr(),precondition_feasible=True,live_flags=live,all_256_GPR_bits=True,query_SHA256=digest,query_path=str(p),counterexample=str(solver.model()) if answer=='sat' else None,memory_or_async_context_contract=False)

def affine_codes(state,dst):
    expr=state['regs'][dst];zero=s.prior.number(expr,[0]*8);coeff=[]
    for n in range(8):coeff.append((s.prior.number(expr,[int(j==n) for j in range(8)])-zero)&0xffffffff)
    hypothesis=z.BitVecVal(zero,32)+sum([INITIAL['regs'][r]*c for r,c in zip(s.R,coeff)]);q=z.Solver();q.set(timeout=500);q.add(expr!=hypothesis)
    if q.check()!=z.unsat:return []
    codes=[];dest=s.R.index(dst)
    for base in [None,*range(8)]:
        for index in [None,*[n for n in range(8) if n!=4]]:
            for scale in [1,2,4,8]:
                c=[0]*8
                if base is not None:c[base]+=1
                if index is not None:c[index]+=scale
                if c==coeff:codes+=s.prior.enc_lea(dest,base,index,scale,zero,32)
    if not any(coeff):codes.append(s.d.asm('mov '+dst+','+str(zero),0))
    return sorted(set(codes),key=lambda c:(len(c),c))

def signature(state):
    values=[]
    for seed in [0,1,0x7fffffff,0xffffffff]:
        substitutions=[(INITIAL['regs'][r],z.BitVecVal((seed+n*0x1020304)&0xffffffff,32)) for n,r in enumerate(s.R)]
        values.extend(z.simplify(z.substitute(state['regs'][r],*substitutions)).as_long() for r in s.R)
    return tuple(values)

def search(raw,seconds=1.5,max_candidates=512,max_extra_bytes=0):
    start=time.monotonic();goal=s.execute(raw)
    if goal['events']:return dict(alternatives=[],status='MEMORY_BARRIER')
    ins=s.m.instructions(raw);suffix=b'';body=ins
    # A real common final observer/redefinition is retained, not invented.
    if ins and ins[-1].mnemonic in ['cmp','test']:
        suffix=bytes(ins[-1].bytes);body=ins[:-1]
    target=s.execute(b''.join(bytes(i.bytes) for i in body));active=[r for r in s.R if not z.is_true(z.simplify(target['regs'][r]==INITIAL['regs'][r]))]
    if 'esp' in active:return dict(alternatives=[],status='STACK_POINTER_CHANGE_BLOCKED')
    alternatives=[];candidates={b''};nodes=0;tested=set();goal_signature=signature(goal)
    for r in active:candidates.update(affine_codes(target,r))
    # Generate rewrites inside a whole register run, then verify the complete
    # run. This permits many unchanged outputs and later flag definitions.
    pieces=[bytes(i.bytes) for i in body]
    for n in range(len(body)):candidates.add(b''.join(pieces[:n]+pieces[n+1:]))
    generated_slices=0
    for width in [min(8,len(body)),min(4,len(body)),min(3,len(body))]:
        if width<2:continue
        for begin in range(len(body)-width+1):
            if time.monotonic()-start>seconds*.6:break
            local=s.execute(b''.join(pieces[begin:begin+width]));outputs=[r for r in s.R if not z.is_true(z.simplify(local['regs'][r]==INITIAL['regs'][r]))]
            if len(outputs)==1 and outputs[0]!='esp':
                for replacement in affine_codes(local,outputs[0])[:4]:
                    candidates.add(b''.join(pieces[:begin])+replacement+b''.join(pieces[begin+width:]));generated_slices+=1
    # Preserve multiple independent outputs by enumerating execution orders.
    if 1<len(active)<=3:
        import itertools
        for order in itertools.permutations(active):
            choices=[affine_codes(target,r)[:3] for r in order]
            if all(choices):candidates.update(b''.join(c) for c in itertools.product(*choices))
    for a in s.R:
        for b in s.R:
            if a!=b:candidates.add(s.d.asm('xchg '+a+','+b,0))
    constants=sorted({o.imm for i in body for o in i.operands if o.type==s.d.X86_OP_IMM})[:8]
    grammar=s.terminal_programs(target,active or ['eax'],32,source_registers=s.R,constants=constants)
    # Semantically reconstructed candidates precede the broad native grammar.
    ordered=sorted(candidates,key=lambda c:(len(c),c))+grammar
    for code in ordered:
        new=code+suffix
        if new in tested or new==raw or len(new)>len(raw)+max_extra_bytes:continue
        tested.add(new);nodes+=1
        if nodes>max_candidates or time.monotonic()-start>seconds:break
        try:
            state=s.execute(new)
            if state['events'] or signature(state)!=goal_signature:continue
            proof=prove(raw,new)
        except (ValueError,z.Z3Exception):continue
        if proof['proved']:alternatives.append(dict(new=new.hex(),assembly=[i.mnemonic+' '+i.op_str for i in s.m.instructions(new)],bytes_saved=len(raw)-len(new),proof=proof,cycles=None,integration=False))
    return dict(status='BOUNDED_SEARCH_COMPLETE',alternatives=list({v['new']:v for v in alternatives}.values()),nodes=nodes,seconds=time.monotonic()-start,full_register_run_instructions=len(ins),internal_affine_rewrites_generated=generated_slices,ISA='386',max_extra_bytes=max_extra_bytes,search_exhaustive=False,source_flags='All six at final boundary; undefined live flags rejected',whole_function_contract=False)
