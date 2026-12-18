"""Cycle-based USE16/USE32 register permutation enumeration, no CPU costs."""
import itertools
import portable_div_xchg_v57 as g
def cycles(mapping):
    assert set(mapping)==set(mapping.values()),'A permutation must be bijective on its register set'
    assert all(r in g.GPRS for r in mapping) and 'esp' not in mapping,'ESP requires a separate stack model'
    seen=set();out=[]
    for start in mapping:
        if start in seen:continue
        chain=[];at=start
        while at not in seen:seen.add(at);chain.append(at);at=mapping[at]
        assert at==start
        if len(chain)>1:out.append(chain)
    return out
def mov(dst,src,width=32,mode=32):
    assert dst!=src and width in [16,32] and mode in [16,32]
    return (b'\x66' if width!=mode else b'')+bytes([0x8b,0xc0+(g.GPRS.index(dst)<<3)+g.GPRS.index(src)])
def operation(op,dst,src,raw):return dict(operation=op,destination=dst,source=src,hex=raw.hex())
def xops(a,b,width,mode):return [operation('xchg',a,b,blob) for blob in g.xchg_encodings(a,b,width,mode)]
def coptions(cycle,width,mode,temp):
    out=[]
    for shift in range(len(cycle)):
        c=cycle[shift:]+cycle[:shift];anchor=c[0]
        exchanges=[xops(anchor,r,width,mode) for r in reversed(c[1:])]
        for ops in itertools.product(*exchanges):out.append(('xchg-cycle',list(ops)))
        if 'eax' not in c:
            swaps=[('eax',anchor)]+[('eax',r) for r in reversed(c[1:])]+[('eax',anchor)]
            out.append(('xchg-eax-scratch',[xops(a,b,width,mode)[0] for a,b in swaps]))
        if temp:
            ops=[operation('mov',temp,anchor,mov(temp,anchor,width,mode))]
            ops += [operation('mov',a,b,mov(a,b,width,mode)) for a,b in zip(c,c[1:])]
            ops += [operation('mov',c[-1],temp,mov(c[-1],temp,width,mode))];out.append(('mov-temporary',ops))
            for exchange in xops(temp,c[-1],width,mode):
                hybrid=[operation('mov',temp,anchor,mov(temp,anchor,width,mode)),exchange]
                hybrid += [operation('mov',a,b,mov(a,b,width,mode)) for a,b in zip(c[:-1],c[1:-1]+[temp])]
                out.append(('hybrid-temp-xchg',hybrid))
    return out
def simulate(operations):
    state={r:r for r in g.GPRS}
    for op in operations:
        a,b=op['destination'],op['source']
        if op['operation']=='mov':state[a]=state[b]
        elif op['operation']=='xchg':state[a],state[b]=state[b],state[a]
        else:raise ValueError(op)
    return state
def generate(mapping,width=32,mode=32,dead_temporary=None,max_variants=128,exact_bytes=None):
    cycle_list=cycles(mapping);assert dead_temporary not in mapping and dead_temporary!='esp'
    choices=[coptions(c,width,mode,dead_temporary) for c in cycle_list];all_rows=[];seen=set()
    def save(kind,ops):
        raw=b''.join(bytes.fromhex(op['hex']) for op in ops)
        if raw in seen:return
        state=simulate(ops);expected={r:mapping.get(r,r) for r in g.GPRS}
        assert all(state[r]==expected[r] for r in g.GPRS if r!=dead_temporary)
        seen.add(raw);all_rows.append(dict(kind=kind,hex=raw.hex(),bytes=len(raw),instructions=len(ops),operations=ops,
            short_accumulator_XCHG=sum(op['operation']=='xchg' and len(bytes.fromhex(op['hex']))==(1 if width==mode else 2) for op in ops),
            MOV=sum(op['operation']=='mov' for op in ops),XCHG=sum(op['operation']=='xchg' for op in ops),
            liveout_masks={r:(0xffff0000 if width==16 else 0) if r==dead_temporary else 0xffffffff for r in g.GPRS},
            width=width,mode=mode,flags_preserved=True,final_register_sources=state,measured_CPU_cost=None,integration_approved=False))
    if not choices:save('identity',[])
    else:
        # Keep pure families before mixed combinations, so a Cartesian-product
        # limit cannot silently discard every MOV or every compact XCHG path.
        for kind in ['mov-temporary','xchg-cycle','xchg-eax-scratch','hybrid-temp-xchg']:
            selected=[next((row for row in rows if row[0]==kind),None) for rows in choices]
            if all(selected):save(kind,[op for _,ops in selected for op in ops])
        for combination in itertools.product(*choices):
            save('+'.join(kind for kind,_ in combination),[op for _,ops in combination for op in ops])
            if len(all_rows)>=max_variants:break
    # Prefix transpositions plus MOV realization of the residual permutation
    # provide hybrids inside a single cycle, rather than only between cycles.
    if dead_temporary:
        regs=list(mapping)
        for a,b in itertools.combinations(regs,2):
            prefix=xops(a,b,width,mode)[0];state=simulate([prefix]);inverse={v:r for r,v in state.items()}
            residual={r:inverse[mapping[r]] for r in mapping};residual_cycles=cycles(residual)
            ops=[prefix]
            for c in residual_cycles:ops+=next(ops for kind,ops in coptions(c,width,mode,dead_temporary) if kind=='mov-temporary')
            save('hybrid-xchg-prefix+MOV',ops)
    # No cycle count/instruction-count proxy is labelled processor speed.
    if exact_bytes is not None:all_rows=[row for row in all_rows if row['bytes']==exact_bytes]
    return dict(cycles=cycle_list,mapping=mapping,width=width,mode=mode,dead_temporary=dead_temporary,candidates=all_rows,exact_bytes=exact_bytes,
        enumeration_bounded=True,global_optimality_proved=False,CPU_costs_inherited=False,integration_permissions_transferred=False)
def pareto(points,cost='cycles',tolerance=0):
    assert all(point.get(cost) is not None for point in points),'Actual local costs are required for a speed Pareto front'
    return [a for a in points if not any(b['bytes']<=a['bytes'] and b[cost]<=a[cost]+tolerance and
        (b['bytes']<a['bytes'] or b[cost]<a[cost]-tolerance) for b in points if b is not a)]
