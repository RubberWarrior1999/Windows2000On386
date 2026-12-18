"""SSA, typed x86 bit vectors and bounded semantic beam superoptimization.

Z3 verifies candidates; enumeration/beam search constructs programs. No memory,
stack, atomic, indirect-entry or undefined-flag obligation is silently waived.
"""
import functools,hashlib,inspect,json,random,time
import lea_sequences_v53 as prior
v=prior.v;d=v.d;z=prior.z;m=prior.m;R=prior.R;O=d.R/'reports/superopt-v55'
BUDGET=dict(window_3_5_nodes=6000,window_6_8_nodes=10000,window_9_16_nodes=16000,
    beam_width=3,max_generated_instructions=4,max_seconds_per_window=25,
    SMT_timeout_ms=750,max_SMT_queries_per_window=24,priority_windows_per_module=12,
    whole_basic_block_instruction_limit=32,unknown_is_failure=True)

def configure():
    src=inspect.getsource(m.execute).replace('@functools.lru_cache(maxsize=4096)','')
    src=src.replace("if op not in ['mov'","if op not in ['mul','imul','shld','shrd','mov'")
    needle="        elif op=='mov':write(0,read(1))"
    replacement="""        elif op in ['mul','imul']:
            if any(o.type==xc.X86_OP_MEM for o in a):raise ValueError('Memory multiply needs fault model')
            implicit=len(a)==1
            if not implicit and op!='imul':raise ValueError('Invalid MUL')
            width=a[0].size*8
            x=z.Extract(width-1,0,regs['eax']) if implicit and width<32 else regs['eax'] if implicit else read(0) if len(a)==2 else read(1)
            y=read(0) if implicit else read(1) if len(a)==2 else read(2)
            if y.size()!=width:y=z.Extract(width-1,0,y) if y.size()>width else z.SignExt(width-y.size(),y)
            ext=z.SignExt if op=='imul' else z.ZeroExt
            product=ext(width,x)*ext(width,y);low=z.Extract(width-1,0,product)
            if implicit:
                if width==8:regs['eax']=z.Concat(z.Extract(31,16,regs['eax']),product)
                elif width==16:
                    regs['eax']=z.Concat(z.Extract(31,16,regs['eax']),low)
                    regs['edx']=z.Concat(z.Extract(31,16,regs['edx']),z.Extract(31,16,product))
                elif width==32:regs['eax']=low;regs['edx']=z.Extract(63,32,product)
                else:raise ValueError('Unsupported multiply width')
            else:write(0,low)
            overflow=product!=z.SignExt(width,low) if op=='imul' else z.Extract(2*width-1,width,product)!=0
            put('CF',overflow);put('OF',overflow)
            for flag in ['SF','ZF','AF','PF']:uf(flag,j)
        elif op in ['shld','shrd']:
            if len(a)!=3 or a[2].type!=X86_OP_IMM or any(o.type==xc.X86_OP_MEM for o in a):raise ValueError('Variable/memory double shift requires separate proof')
            x,y=read(0),read(1);width=x.size();count=a[2].imm&31
            if count>=width:raise ValueError('386 undefined double-shift count')
            if count:
                value=(x<<count)|z.LShR(y,width-count) if op=='shld' else z.LShR(x,count)|(y<<(width-count))
                write(0,value);szp(value);put('CF',z.Extract(width-count if op=='shld' else count-1,width-count if op=='shld' else count-1,x)==1)
                uf('AF',j);uf('OF',j)
        elif op=='mov':write(0,read(1))"""
    assert needle in src;src=src.replace(needle,replacement);ns=dict(m.__dict__)
    exec(compile(src,'v55-typed-arithmetic-model','exec'),ns)
    return functools.lru_cache(maxsize=12000)(ns['execute'])
execute=configure()

def variables(expr):
    found=set();todo=[expr];seen=set()
    while todo:
        e=todo.pop();key=e.get_id()
        if key in seen:continue
        seen.add(key)
        if z.is_const(e) and e.decl().kind()==z.Z3_OP_UNINTERPRETED:found.add(str(e))
        todo.extend(e.children())
    return found

def ssa(raw,mode=32):
    state=execute(raw,mode);ins=m.instructions(raw,mode);versions={r:0 for r in R};nodes=[]
    for i,snapshot in zip(ins,state['states']):
        reads,writes=i.regs_access();families=lambda ids:sorted({m.FAMILIES[i.reg_name(n)][0] for n in ids if i.reg_name(n) in m.FAMILIES})
        inputs={r:r+'_'+str(versions[r]) for r in families(reads)};outputs={}
        for r in families(writes):versions[r]+=1;outputs[r]=dict(SSA=r+'_'+str(versions[r]),bits=32,expression=z.simplify(snapshot[1][r]).sexpr())
        nodes.append(dict(offset=i.address,bytes=bytes(i.bytes).hex(),op=i.mnemonic,operands=i.op_str,inputs=inputs,outputs=outputs,
            defined_flags={f:z.simplify(snapshot[2][f]).sexpr() for f in m.FLAGS if f not in snapshot[3]},undefined_flags=sorted(snapshot[3])))
    return dict(nodes=nodes,outputs={r:z.simplify(state['regs'][r]).sexpr() for r in R},
        EDX_EAX_64=z.simplify(z.Concat(state['regs']['edx'],state['regs']['eax'])).sexpr(),
        undefined_flags=sorted(state['undefined']),memory_events=len(state['events']),
        widths='8/16-bit writes update complete32-bit containers; MUL/IMUL1-operand products include the full16/32/64-bit result.')

PROOF_CACHE={}
BUDGET_GUARD=None
PROOF_CONTEXT={}
def record_counterexample(solver,result,kind):
    if result not in [z.sat,z.unknown]:return
    O.mkdir(exist_ok=True);query=solver.to_smt2();record=dict(id=d.sha(query.encode()),kind=kind,result=str(result),
        context=PROOF_CONTEXT,query=query,accepted=False)
    if result==z.sat:
        model=solver.model();record['witness']=z.And(*[decl()==model[decl] for decl in model.decls() if decl.arity()==0]).sexpr()
        record['values']={str(decl):str(model[decl]) for decl in model.decls()}
    else:record['reason']=solver.reason_unknown()
    with (O/'counterexamples.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(record)+'\n')
def poll_budget(kind):
    if BUDGET_GUARD is not None:BUDGET_GUARD(kind)
def verify(old,new,precondition=None,mode=32,save=None):
    poll_budget('proof')
    condition=z.BoolVal(True) if precondition is None else precondition;a,b=execute(old,mode),execute(new,mode)
    if a['events'] or b['events']:return dict(proved=False,reason='MEMORY_TRANSACTION_AND_FAULT_PROOF_REQUIRED')
    if a['undefined'] or b['undefined']:
        return dict(proved=False,reason='UNDEFINED_FLAG_LIVENESS_OR_EXACT_PROVENANCE_REQUIRED',old_undefined=sorted(a['undefined']),new_undefined=sorted(b['undefined']))
    normalized=lambda s:([z.simplify(s['regs'][r]).sexpr() for r in R],[z.simplify(s['flags'][f]).sexpr() for f in m.FLAGS],sorted(s['undefined']))
    key=hashlib.sha256(json.dumps([mode,normalized(a),normalized(b),condition.sexpr(),R,m.FLAGS]).encode()).hexdigest()
    if key in PROOF_CACHE:return dict(PROOF_CACHE[key],cache_hit=True)
    solver=z.Solver();solver.set(timeout=BUDGET['SMT_timeout_ms']);solver.add(condition);feasible=solver.check()
    if feasible!=z.sat:return dict(proved=False,reason='UNSAT_OR_UNKNOWN_PRECONDITION',result=str(feasible))
    solver.add(z.Or(*([a['regs'][r]!=b['regs'][r] for r in R]+[a['flags'][f]!=b['flags'][f] for f in m.FLAGS])))
    result=solver.check();row=dict(proved=result==z.unsat,result=str(result),precondition_satisfiable=True,
        precondition=condition.sexpr(),all_256_GPR_bits=True,all_six_arithmetic_flags_defined_and_equal=True,
        changed_internal_boundaries_allowed=True,memory_events=0,cache_hit=False,
        counterexample={str(x):str(solver.model()[x]) for x in solver.model().decls()} if result==z.sat else None)
    record_counterexample(solver,result,'COMPLETE_PROGRAM_EQUIVALENCE')
    if save:
        payload=solver.to_smt2().encode('utf-8');digest=d.sha(payload)
        save=save.with_name(save.stem+'-'+digest+save.suffix)
        save.parent.mkdir(exist_ok=True)
        if save.exists():assert save.read_bytes()==payload,'Immutable proof collision'
        else:save.write_bytes(payload)
        row.update(query=str(save),sha256=digest)
    PROOF_CACHE[key]=row;return row

def terminal_programs(state,active,width,source_registers=None,constants=None):
    names=R if width==32 else prior.lm.R16
    sources=sorted(set(active)|set(source_registers or []),key=R.index)
    constants=sorted(set([0]+list(constants or [])))[:12]
    counts=sorted({1,2,3,4,7,8,15,16,31}&set(range(1,width)))
    codes=set()
    for dst in active:
        name=names[R.index(dst)]
        for src in sources:
            source=names[R.index(src)]
            for op in ['mov','add','sub','and','or','xor']:
                if op=='mov' and dst==src:continue
                codes.add(d.asm(op+' '+name+','+source,0))
        for op in ['shl','shr','sar','rol','ror']:
            for count in counts:codes.add(d.asm(op+' '+name+','+str(count),0))
        for op in ['neg','not','inc','dec']:codes.add(d.asm(op+' '+name,0))
        for source in sources:
            for displacement in constants:
                rid=R.index(source);codes.update(prior.enc_lea(R.index(dst),rid,None,1,displacement&0xffffffff,width))
                if displacement:
                    for op in ['add','sub']:codes.add(d.asm(op+' '+name+','+str(displacement),0))
        for scale in [1,2,4,8]:
            # Address grammar also admits source registers which are active
            # outputs. Proofs, not the addressing spelling, establish reuse.
            for source in sources:
                for index in sources:
                    if index=='esp':continue
                    codes.update(prior.enc_lea(R.index(dst),R.index(source),R.index(index),scale,0,width))
        if width==32:
            for src in sources:codes.add(d.asm('movzx '+name+','+prior.lm.R16[R.index(src)],0))
        if width==16:
            low={'eax':'al','ebx':'bl','ecx':'cl','edx':'dl'}.get(dst)
            if low:
                for op in ['movzx','movsx']:codes.add(d.asm(op+' '+name+','+low,0))
    return sorted(codes,key=lambda c:(len(c),c))

def beam(old,prefix_count=0,width=32):
    ins=m.instructions(old);prefix=b''.join(bytes(i.bytes) for i in ins[:prefix_count]);suffix=b''
    if ins[-1].mnemonic=='cmp':suffix=bytes(ins[-1].bytes)
    else:return dict(alternatives=[],reason='NO_COMPLETE_FLAG_OBSERVATION_PROOF',budget=BUDGET)
    goal=execute(old);initial=execute(prefix);active=[r for r in R if not z.is_true(z.simplify(goal['regs'][r]==initial['regs'][r]))]
    if not 1<=len(active)<=2:return dict(alternatives=[],reason='OUTPUT_REGISTER_BUDGET',active=active,budget=BUDGET)
    rng=random.Random(551);samples=[[0]*8,[0xffffffff]*8]+[[rng.getrandbits(32) for r in R] for n in range(4)]
    def signature(state):return tuple(tuple(prior.number(state['regs'][r],sample) for sample in samples) for r in active)
    target=signature(goal);wanted={r:variables(goal['regs'][r])&set(R) for r in active};start=time.monotonic();nodes=0;queries=0;alternatives=[];seen={}
    # Bit-influence probes guide liveness and scheduling: e.g. doubling EAX
    # before saving its original bit31 makes a64-bit product unrecoverable.
    dependencies=set().union(*(wanted[r] for r in active));probes=[]
    for register in sorted(dependencies,key=R.index):
        for bit in range(32):
            for background in [0,1]:
                vector=list(samples[background]);vector[R.index(register)]^=1<<bit
                probes.append((background,len(samples),register+':'+str(bit)));samples.append(vector)
    target=signature(goal)
    required_bits={r:{label for base,probe,label in probes if target[active.index(r)][base]!=target[active.index(r)][probe]} for r in active}
    all_required=set().union(*required_bits.values())
    count=len(ins);limit=BUDGET['window_3_5_nodes'] if count<=5 else BUDGET['window_6_8_nodes'] if count<=8 else BUDGET['window_9_16_nodes']
    constants=[prior.number(goal['regs'][r],[0]*8) for r in active]
    constants += [o.imm for i in ins for o in i.operands if o.type==d.X86_OP_IMM and -65536<=o.imm<=65535]
    initial['_samples']=[{r:prior.number(initial['regs'][r],sample) for r in R} for sample in samples]
    terminals=terminal_programs(initial,active,width,dependencies,constants);front=[(0.0,b'',initial)];program_cost={b'':0}
    terminal_ins={code:m.instructions(code)[0] for code in terminals}
    terminal_transfers={code:{r:z.simplify(expr) for r,expr in execute(code)['regs'].items() if not z.eq(z.simplify(expr),z.BitVec(r,32))} for code in terminals}
    # Search hints rank candidates only. Actual selection uses whole-sequence
    # PIT measurements; individual instruction costs are not assumed additive.
    terminal_cost={code:({'imul':18,'mul':25,'shl':3,'shr':3,'sar':3,'rol':3,'ror':3}.get(m.instructions(code)[0].mnemonic,2)+2*sum(p in [0x66,0x67] for p in m.instructions(code)[0].prefix)) for code in terminals}
    for depth in range(1,BUDGET['max_generated_instructions']+1):
        nextfront=[]
        for _,program,current in front:
            for code in terminals:
                if nodes>=limit or time.monotonic()-start>BUDGET['max_seconds_per_window']:break
                nodes+=1;candidate=program+code
                replacements=[(z.BitVec(r,32),current['regs'][r]) for r in R]
                regs=dict(current['regs'])
                for r,expr in terminal_transfers[code].items():regs[r]=z.simplify(z.substitute(expr,*replacements))
                concrete=[concrete_transfer(terminal_ins[code],sample) for sample in current['_samples']]
                state=dict(regs=regs,_samples=concrete)
                sig=tuple(tuple(sample[r] for sample in concrete) for r in active);hcost=program_cost[program]+terminal_cost[code];program_cost[candidate]=hcost
                key=(tuple(z.simplify(state['regs'][r]).sexpr() for r in active),condition_key(True),width)
                pair=(hcost,len(candidate));previous=seen.get(key,[])
                if any(c<=pair[0] and b<=pair[1] for c,b in previous):continue
                seen[key]=[p for p in previous if not(pair[0]<=p[0] and pair[1]<=p[1])]+[pair]
                extra=sum(len((variables(state['regs'][r])&set(R))-wanted[r]) for r in active)
                missing=sum(len(wanted[r]-(variables(state['regs'][r])&set(R))) for r in active)
                influences={r:{label for base,probe,label in probes if sig[active.index(r)][base]!=sig[active.index(r)][probe]} for r in active}
                unavailable=len(all_required-set().union(*influences.values()))
                missing_bits=sum(len(required_bits[r]-influences[r]) for r in active)
                extra_bits=sum(len(influences[r]-required_bits[r]) for r in active)
                distance=sum((x^y).bit_count() for a,b in zip(sig,target) for x,y in zip(a,b))
                score=distance*0.02+unavailable*10000+missing_bits*100+extra_bits*0.5+extra*100+missing*50+len(candidate)*0.01+hcost*0.02
                if sig==target and queries<BUDGET['max_SMT_queries_per_window']:
                    queries+=1;new=prefix+candidate+suffix
                    proof=verify(old,new,save=O/'proofs'/('beam-'+d.sha(old+new)[:24]+'.smt2'))
                    if proof['proved']:alternatives.append(dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in m.instructions(new)],
                        bytes=len(new),instructions=len(m.instructions(new)),theoretical_bytes_saved=len(old)-len(new),proof=proof,construction='ENUMERATIVE_SEMANTIC_BEAM'))
                nextfront.append((score,candidate,state))
            if nodes>=limit or time.monotonic()-start>BUDGET['max_seconds_per_window']:break
        nextfront.sort(key=lambda x:(x[0],len(x[1]),x[1]));front=nextfront[:BUDGET['beam_width']]
        if not front or nodes>=limit or time.monotonic()-start>BUDGET['max_seconds_per_window']:break
    return dict(alternatives=list({x['new']:x for x in alternatives}.values()),generated_nodes=nodes,SMT_queries=queries,
        elapsed_seconds=time.monotonic()-start,budget_exhausted=nodes>=limit or time.monotonic()-start>BUDGET['max_seconds_per_window'],
        active_outputs=active,SSA=ssa(old),budget=BUDGET,original=old.hex(),mode=32)

def condition_key(value):return 'SAT_TRUE_NO_EXTERNAL_ASSUMPTIONS' if value else 'UNSUPPORTED'

def concrete_transfer(i,values):
    """Fast candidate signatures; only the final SMT query admits a program."""
    result=dict(values);op=i.mnemonic;operands=i.operands
    def read(o):
        if o.type==d.X86_OP_IMM:return o.imm
        family,shift=m.FAMILIES[i.reg_name(o.reg)];return (values[family]>>shift)&((1<<(o.size*8))-1)
    target=operands[0];width=target.size*8;mask=(1<<width)-1
    x=read(target);y=read(operands[1]) if len(operands)>1 and operands[1].type!=d.X86_OP_MEM else None
    if op=='lea':
        mem=operands[1].mem;value=mem.disp
        for rid,scale in [(mem.base,1),(mem.index,mem.scale)]:
            if rid:
                family,shift=m.FAMILIES[i.reg_name(rid)];value+=((values[family]>>shift)&((1<<(i.addr_size*8))-1))*scale
        value&=(1<<(i.addr_size*8))-1
    elif op in ['mov','movzx']:value=y
    elif op=='movsx':
        bits=operands[1].size*8;value=y-(1<<bits) if y&(1<<(bits-1)) else y
    elif op=='add':value=x+y
    elif op=='sub':value=x-y
    elif op=='and':value=x&y
    elif op=='or':value=x|y
    elif op=='xor':value=x^y
    elif op=='neg':value=-x
    elif op=='not':value=~x
    elif op=='inc':value=x+1
    elif op=='dec':value=x-1
    else:
        count=y&31
        if op in ['rol','ror']:
            count%=width
            value=x if not count else ((x<<count)|(x>>(width-count))) if op=='rol' else ((x>>count)|(x<<(width-count)))
        elif op=='shl':value=x<<count
        elif op=='shr':value=x>>count
        elif op=='sar':value=(x-(1<<width) if x&(1<<(width-1)) else x)>>count
        else:raise ValueError('Unmodeled concrete terminal '+op)
    family,shift=m.FAMILIES[i.reg_name(target.reg)]
    result[family]=((values[family]&~(mask<<shift))|((value&mask)<<shift))&0xffffffff
    return result

_EXECUTE_LITERAL=execute
@functools.lru_cache(maxsize=12000)
def execute(raw,mode=32):
    """Normalize CL only when the unchanged prefix proves its masked count.

    This is a data/flag model normalization, never a proposed byte patch or a
    claim that the immediate encoding has the same fetch/debug boundaries.
    """
    ins=m.instructions(raw,mode)
    shifts={'shl','sal','shr','sar','shld','shrd','rol','ror'}
    if not any(i.mnemonic in shifts and i.operands[-1].type==d.X86_OP_REG for i in ins):return _EXECUTE_LITERAL(raw,mode)
    normalized=b''
    for i in ins:
        if i.mnemonic in shifts and i.operands[-1].type==d.X86_OP_REG:
            if i.reg_name(i.operands[-1].reg)!='cl':raise ValueError('Unsupported variable-count register')
            state=_EXECUTE_LITERAL(normalized,mode);count=z.simplify(z.Extract(4,0,state['regs']['ecx']))
            if not z.is_bv_value(count):raise ValueError('CL low5 count not proved constant by unchanged code; range/path model required')
            operands=i.op_str.rsplit(',',1)[0]+','+str(count.as_long())
            if mode==32:piece=d.asm(i.mnemonic+' '+operands,0)
            else:
                from keystone import Ks,KS_ARCH_X86,KS_MODE_16
                piece=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(i.mnemonic+' '+operands,0)[0])
            normalized+=piece
        else:normalized+=bytes(i.bytes)
    result=dict(_EXECUTE_LITERAL(normalized,mode));result['known_CL_normalization']=dict(original=raw.hex(),semantic_encoding=normalized.hex(),count_low5_proved_from_code=True)
    return result

FIXTURES=[
 ('MUL32-full64','mov ecx,2;mul ecx;cmp edi,esi',1,32),
 ('MUL16-full32','mov cx,2;mul cx;cmp edi,esi',1,16),
 ('MUL8-full16','mov cl,2;mul cl;cmp edi,esi',1,16),
 ('IMUL64-signed','mov ecx,-1;imul ecx;cmp edi,esi',1,32),
 ('chain-3','lea eax,[ebx+4];lea eax,[eax+8];cmp edx,ecx',0,32),
 ('chain-5','mov eax,ebx;add eax,4;sub eax,2;lea eax,[eax+8];cmp edx,ecx',0,32),
 ('chain-8','mov eax,ebx;add eax,4;sub eax,2;inc eax;dec eax;add eax,8;sub eax,8;cmp edx,ecx',0,32),
 ('chain-12','mov eax,ebx;add eax,4;sub eax,2;inc eax;dec eax;add eax,8;sub eax,8;not eax;not eax;xor eax,0;or eax,0;cmp edx,ecx',0,32),
 ('no-LEA-boolean','mov eax,ebx;xor eax,edx;xor eax,edx;and eax,65535;cmp ecx,esi',0,32)]

def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rows=[]
    for name,code,prefix,width in FIXTURES:
        raw=d.asm(code,0);row=beam(raw,prefix,width);row.update(name=name,assembly=code,classification='SYNTHETIC_SEARCH_REGRESSION_NOT_REAL_CODE')
        rows.append(row);v.dump(O/'progress.json',dict(completed=len(rows),total=len(FIXTURES),windows=rows))
        print('SSA BEAM',name,len(row['alternatives']),row.get('generated_nodes'),row.get('budget_exhausted'),flush=True)
    v.dump(O/'catalog.json',dict(status='COMPLETE_BUDGETED_SSA_BEAM_RESEARCH',budgets=BUDGET,windows=rows,
        normalization_cache='Register expressions and semantic signatures; proof cache includes complete outputs, defined flags, mode and satisfiable precondition.',
        supported_memory='Register-only candidates; any actual memory transaction, stack change or atomic instruction remains blocked without its own model.',
        variable_shifts='Unproved variable-count and architecturally undefined count ranges fail closed.',
        primary_semantics=['https://pdos.csail.mit.edu/6.828/2018/readings/i386/MUL.htm','https://pdos.csail.mit.edu/6.828/2018/readings/i386/IMUL.htm','https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHLD.htm','https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHRD.htm'],
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
