"""Project-neutral DIV/IDIV relations and bounded multi-output USE32 synthesis.

No binary writer, CPU cost table, site offset or integration authorization.
Every result requires local flags, CFG-entry, memory/restart and performance proofs.
"""
import collections,struct
GPRS=('eax','ecx','edx','ebx','esp','ebp','esi','edi');MASK=(1<<32)-1
def form(register=None,constant=0):
    values=[0]*9
    if register is not None:values[GPRS.index(register)]=1
    values[-1]=constant&MASK;return tuple(values)
def plus(a,b):return tuple((x+y)&MASK for x,y in zip(a,b))
def times(a,n):return tuple((x*n)&MASK for x in a)
def signed(n):return n-(1<<32) if n&(1<<31) else n
def xchg_encodings(a,b,width=32,mode=32):
    assert width in [16,32] and mode in [16,32]
    a=GPRS.index(a);b=GPRS.index(b)
    if a==b:return [] # 90h/NOP and redundant self exchanges are not synthesis atoms.
    prefix=b'\x66' if width!=mode else b'';rows=[]
    if a==0 or b==0:rows.append(prefix+bytes([0x90+(b if a==0 else a)]))
    rows.extend([prefix+bytes([0x87,0xc0+(a<<3)+b]),prefix+bytes([0x87,0xc0+(b<<3)+a])])
    return list(dict.fromkeys(rows))
def lea_encoding(dst,base,index=None,scale=1,disp=0,force=None):
    assert scale in [1,2,4,8] and index!='esp'
    dest=GPRS.index(dst);bas=None if base is None else GPRS.index(base);idx=None if index is None else GPRS.index(index)
    if bas is None:
        assert idx is not None
        return bytes([0x8d,(dest<<3)|4,([1,2,4,8].index(scale)<<6)|(idx<<3)|5])+struct.pack('<I',disp&MASK)
    if force=='disp32':mod=2;tail=struct.pack('<I',disp&MASK)
    elif force=='disp8' or disp or bas==5:
        if -128<=disp<=127:mod=1;tail=bytes([disp&255])
        else:mod=2;tail=struct.pack('<I',disp&MASK)
    else:mod=0;tail=b''
    sib=idx is not None or bas==4 or force=='sib'
    blob=bytes([0x8d,(mod<<6)|(dest<<3)|(4 if sib else bas)])
    if sib:blob+=bytes([([1,2,4,8].index(scale) if idx is not None else 0)<<6|(4 if idx is None else idx)<<3|bas])
    return blob+tail
def division_rewrites(divisor,width=32,signed_division=False):
    """Post-success identities only: keep the original DIV/IDIV and all #DE paths."""
    assert width in [8,16,32]
    return dict(width=width,signed=signed_division,
        low_product='d*q = n_low-r (mod2^w)',negative_low_product='-d*q = r-n_low (mod2^w)',
        remainder='r = n_low-d*q (mod2^w)',dividend='n_low = d*q+r (mod2^w)',
        full_product='extend(d)*extend(q) = n_2w-extend(r) (mod2^(2w))',
        extension='sign' if signed_division else 'zero',
        required=['Original DIV/IDIV succeeded; divisor nonzero; quotient fits destination width',
            'Use pre-DIV SSA divisor and dividend versions, not overwritten AL/AH/AX/DX/EAX/EDX',
            'Saved operands still available on every reachable entry',
            'All live flags and full register containers checked separately',
            'No division removed and no #DE behavior waived'],divisor=divisor,integration_approved=False)
def checkpoint_gate(old,new,address_regs,value_regs,continuation,old_event,new_event,live_flags_equal):
    """Check register liveness at an unchanged memory event, never bless COW changes."""
    changed={r for r in GPRS if old[r]!=new[r]};required=set(address_regs)|set(value_regs)
    pending=set(changed)
    for reads,writes in continuation:
        required.update(set(reads)&pending);pending.difference_update(writes)
    allowed=old_event==new_event and not changed&required and live_flags_equal
    return dict(passed=allowed,changed=sorted(changed),changed_live=sorted(changed&required),
        accepted_dead_changes=sorted(changed-required) if allowed else [],event_unchanged=old_event==new_event,
        final_state_SMT_and_actual_fault_retry_still_required=True,permissions_segments_linear_address_COW_atomicity_not_waived=True)

def atoms(mutable,sources,multipliers,displacements):
    result=[]
    def add(op,dst,a,b,k,blob):result.append((op,dst,a,b,k,blob))
    for dst in mutable:
        di=GPRS.index(dst)
        for src in sources:
            si=GPRS.index(src)
            if src!=dst:
                add('mov',dst,src,None,0,bytes([0x8b,0xc0+(di<<3)+si]))
                add('mov',dst,src,None,0,bytes([0x89,0xc0+(si<<3)+di]))
                add('add',dst,src,None,0,bytes([0x01,0xc0+(si<<3)+di]))
                add('sub',dst,src,None,0,bytes([0x29,0xc0+(si<<3)+di]))
            for coefficient in multipliers:
                if -128<=coefficient<=127:add('imul',dst,src,None,coefficient,bytes([0x6b,0xc0+(di<<3)+si,coefficient&255]))
                add('imul',dst,src,None,coefficient,bytes([0x69,0xc0+(di<<3)+si])+struct.pack('<I',coefficient&MASK))
            for disp in displacements:
                for force in [None,'disp8','disp32','sib']:
                    blob=lea_encoding(dst,src,disp=disp,force=force)
                    if src!=dst or disp:add('lea',dst,src,None,disp,blob)
                for index in sources:
                    if index=='esp':continue
                    for scale in [1,2,4,8]:
                        for force in [None,'disp32']:
                            add('lea'+str(scale),dst,src,index,disp,lea_encoding(dst,src,index,scale,disp,force))
        add('neg',dst,None,None,0,bytes([0xf7,0xd8+di]))
        for count in [1,2,3]:
            add('shl',dst,None,None,count,bytes([0xc1,0xe0+di,count]))
            if count==1:add('shl',dst,None,None,count,bytes([0xd1,0xe0+di]))
    for n,a in enumerate(mutable):
        for b in mutable[n+1:]:
            for blob in xchg_encodings(a,b):add('xchg',a,b,None,0,blob)
    return list(dict.fromkeys(result))
def apply(state,atom):
    op,dst,a,b,k,raw=atom;out=dict(state)
    if op=='xchg':out[dst],out[a]=state[a],state[dst]
    elif op=='mov':out[dst]=state[a]
    elif op=='imul':out[dst]=times(state[a],k)
    elif op=='add':out[dst]=plus(state[dst],state[a])
    elif op=='sub':out[dst]=plus(state[dst],times(state[a],-1))
    elif op=='neg':out[dst]=times(state[dst],-1)
    elif op=='shl':out[dst]=times(state[dst],1<<k)
    elif op.startswith('lea'):
        value=state[a]
        if b is not None:value=plus(value,times(state[b],int(op[3:])))
        out[dst]=plus(value,form(constant=k))
    else:raise ValueError(op)
    return out
def synthesize(goals,exact_bytes,initial=None,mutable=None,sources=None,multipliers=(),displacements=(),max_depth=4,max_nodes=180000,beam=64):
    initial=initial or {r:form(r) for r in GPRS};mutable=list(mutable or goals);sources=list(sources or dict.fromkeys(mutable))
    assert 'esp' not in mutable,'ESP needs a separate stack/fault model, never an unrestricted synthesis temporary'
    target=dict(initial);target.update(goals)
    constants=set([0,*displacements,*[signed(value[-1]) for value in goals.values()]])
    grammar=atoms(mutable,sources,list(multipliers),sorted(constants));frontier=[(initial,(),0)];seen=set();expanded=0;found=[]
    def score(node):
        state,program,size=node;values=list(state.values());wanted=list(goals.values())
        coverage=sum(v in values for v in wanted);positions=sum(state[r]==v for r,v in goals.items())
        distance=sum(min(sum(abs(signed(x-y)) for x,y in zip(v,u)) for u in values) for v in wanted)
        return coverage,positions,-distance,-len(program),-size
    for depth in range(max_depth):
        nexts=[]
        for state,program,size in sorted(frontier,key=score,reverse=True):
            for atom in grammar:
                total=size+len(atom[-1])
                if total>exact_bytes:continue
                expanded+=1
                if expanded>max_nodes:break
                new=apply(state,atom)
                if new==state:continue
                history=program+(atom,)
                # Equal final expressions/bytes do not imply equal processor
                # cost. Keep distinct instruction mixes and short/long XCHG.
                mix=tuple(sorted(collections.Counter((a[0],len(a[-1])) for a in history).items()))
                key=(tuple(new[r] for r in GPRS),total,mix)
                if key in seen:continue
                seen.add(key);candidate=(new,program+(atom,),total)
                if total==exact_bytes and new==target:
                    found.append(candidate)
                if total<exact_bytes:nexts.append(candidate)
            if expanded>max_nodes:break
        if expanded>max_nodes:break
        frontier=sorted(nexts,key=score,reverse=True)[:beam]
    found=sorted(found,key=lambda row:(sum(a[0]=='imul' for a in row[1]),row[2],len(row[1])))[:32]
    return dict(candidates=[dict(hex=b''.join(atom[-1] for atom in program).hex(),bytes=size,
        operations=[dict(operation=a[0],destination=a[1],source=a[2],index=a[3],constant=a[4],hex=a[-1].hex()) for a in program],
        final_forms=state,flags_obligation='Prove all live/defined flags; grammar arithmetic may change or undefine flags. No automatic acceptance.') for state,program,size in found],
        expanded=expanded,budget_exhausted=expanded>max_nodes,exact_size_required=exact_bytes,executable_NOP_allowed=False,
        global_optimality_proved=False,integration_approved=False)
