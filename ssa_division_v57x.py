"""Conservative all-known-entry affine SSA, with successful DIV relations.

Back edges are havoc entries. Phi joins retain only identical facts; unknown
indirect targets and untyped interior references never become certificates.
"""
import collections
import arithmetic_knownbits_v56 as k
from portable_division_audit_v57 import blocks_for

def analyze(graph,width=32,maximum_updates=400000,targets=None):
    mask=(1<<width)-1;roots=set(graph['roots']);blocks,succ=blocks_for(graph['ins'],roots)
    original_blocks=len(blocks)
    if targets is not None:
        owner={i.address:block for block,chunk in blocks.items() for i in chunk};pred=collections.defaultdict(list)
        for source,destinations in succ.items():
            for destination in destinations:pred[destination].append(source)
        needed={owner[pc] for pc in targets if pc in owner};pending=list(needed)
        while pending:
            at=pending.pop()
            if at in roots:continue
            for source in pred[at]:
                if source not in needed:needed.add(source);pending.append(source)
        blocks={at:chunk for at,chunk in blocks.items() if at in needed};succ={at:[x for x in dest if x in needed] for at,dest in succ.items() if at in needed}
    unknown=tuple([None]*8);empty=(unknown,{});incoming={r:empty for r in roots if r in blocks};todo=collections.deque(incoming);queued=set(todo);updates=0
    edge_states=collections.defaultdict(dict)
    def form(parts):
        result=tuple(sorted((v,c&mask) for v,c in parts.items() if c&mask));return result if len(result)<=32 else None
    def leaf(name):return ((name,1),)
    def const(value):return form({'#':value})
    def add(a,b,scale=1):
        if a is None or b is None:return None
        out=dict(a)
        for key,value in b:out[key]=out.get(key,0)+scale*value
        return form(out)
    def times(a,value):return form({key:c*value for key,c in a}) if a is not None else None
    def join(a,b):
        if a is None:return b
        regs=tuple(x if x==y else None for x,y in zip(a[0],b[0]));relations={pc:q for pc,q in a[1].items() if pc in b[1] and b[1][pc]==q}
        return regs,relations
    def execute(block,state,collect=False):
        regs=list(state[0]);relations=dict(state[1]);observations={};stack=[]
        def readreg(name):
            alias=k.ALIASES.get(name)
            if not alias or alias[1] or alias[2]<width:return None
            index=alias[0]
            if regs[index] is None:regs[index]=leaf('phi:%x:%s'%(block,k.GPRS[index]))
            return regs[index]
        def operand(i,o):return const(o.imm) if o.type==2 else readreg(i.reg_name(o.reg)) if o.type==1 else None
        for i in blocks[block]:
            if collect:observations[i.address]=(tuple(regs),dict(relations))
            op=i.mnemonic;a=i.operands
            relocated=any(x in graph['fixups'] for x in range(i.address,i.address+i.size))
            if op.startswith('call') or op in ['int','syscall','sysenter','lcall','ljmp'] or relocated:
                regs=[leaf('barrier:%x:%s'%(i.address,r)) for r in k.GPRS];relations={};stack=[];continue
            if op=='push' and len(a)==1 and (a[0].type==2 or a[0].type==1 and i.reg_name(a[0].reg) in k.ALIASES):
                value=operand(i,a[0]);size=a[0].size;sp=readreg('esp');regs[4]=add(sp,const(-size))
                stack.append((value,size,regs[4]))
                if collect:observations[i.address,'after']=(tuple(regs),dict(relations))
                continue
            if op=='pop' and len(a)==1 and a[0].type==1 and i.reg_name(a[0].reg) in k.ALIASES:
                destination=k.ALIASES.get(i.reg_name(a[0].reg));size=a[0].size;sp=readreg('esp')
                value=stack.pop() if stack else None
                if destination:
                    regs[destination[0]]=value[0] if value and value[1]==size and value[2]==sp and a[0].size*8>=width else leaf('unknown-pop:%x'%i.address)
                if destination and destination[0]==4:regs[4]=leaf('POP-ESP:%x'%i.address);stack=[]
                else:regs[4]=add(sp,const(size))
                if collect:observations[i.address,'after']=(tuple(regs),dict(relations))
                continue
            # No frame/segment non-alias assumption is imported. Explicit or
            # implicit memory activity invalidates the local pushed-value fact.
            if any(o.type==3 for o in a) and op!='lea' or op.startswith(('stos','movs','ins','outs')) or op in ['enter','leave','pushf','pushfd','popf','popfd']:
                stack=[]
            if op in ['div','idiv']:
                bits=a[0].size*8
                if bits==width:
                    low=readreg('eax');high=readreg('edx');divisor=operand(i,a[0]);saved=[r for n,r in enumerate(k.GPRS) if n not in [0,2,4] and regs[n]==low]
                    token='D%xw%d'%(i.address,width);q=leaf(token+':q');rem=leaf(token+':r')
                    relations[i.address]=dict(width=width,signed=op=='idiv',divisor=divisor,dividend_low=low,dividend_high=high,q=q,r=rem,
                        saved_low_at_DIV=saved,original_DIV_retained=True,DE_paths_unchanged=True)
                    regs[0],regs[2]=q,rem
                else:
                    regs[0]=leaf('other-DIV:%x:eax'%i.address);regs[2]=leaf('other-DIV:%x:edx'%i.address);relations={}
                if collect:observations[i.address,'after']=(tuple(regs),dict(relations))
                continue
            destination=k.ALIASES.get(i.reg_name(a[0].reg)) if a and a[0].type==1 else None
            modeled=set();value=None
            if op=='mov' and destination and a[0].size*8>=width:value=operand(i,a[1]);modeled={destination[0]}
            elif op=='xchg' and len(a)==2 and all(o.type==1 and o.size*8>=width for o in a):
                first,second=[k.ALIASES.get(i.reg_name(o.reg)) for o in a]
                if first and second:
                    aa,bb=readreg(i.reg_name(a[0].reg)),readreg(i.reg_name(a[1].reg));regs[first[0]],regs[second[0]]=bb,aa;modeled={first[0],second[0]}
            elif op in ['xor','sub'] and destination and len(a)==2 and a[0].type==a[1].type==1 and a[0].reg==a[1].reg and a[0].size*8>=width:
                value=const(0);modeled={destination[0]}
            elif op in ['add','sub'] and destination and len(a)==2 and a[0].size*8>=width:
                value=add(operand(i,a[0]),operand(i,a[1]),-1 if op=='sub' else 1);modeled={destination[0]}
            elif op in ['inc','dec','neg'] and destination and a[0].size*8>=width:
                source=operand(i,a[0]);value=times(source,-1) if op=='neg' else add(source,const(1 if op=='inc' else -1));modeled={destination[0]}
            elif op in ['shl','sal'] and destination and len(a)==2 and a[1].type==2 and a[0].size*8>=width:
                value=times(operand(i,a[0]),1<<(a[1].imm&31));modeled={destination[0]}
            elif op=='imul' and destination and len(a)==3 and a[2].type==2 and a[0].size*8>=width:
                value=times(operand(i,a[1]),a[2].imm);modeled={destination[0]}
            elif op=='lea' and destination and a[0].size*8>=width and i.addr_size*8>=width:
                mem=a[1].mem;value=const(mem.disp)
                if mem.base:value=add(value,readreg(i.reg_name(mem.base)))
                if mem.index:value=add(value,readreg(i.reg_name(mem.index)),mem.scale)
                modeled={destination[0]}
            elif op in ['cdq','cwd']:
                regs[2]=leaf('sign-high:%x'%i.address);modeled={0,2}
            if destination and destination[0] in modeled and op!='xchg':regs[destination[0]]=value
            try:written={k.ALIASES[i.reg_name(r)][0] for r in i.regs_access()[1] if i.reg_name(r) in k.ALIASES}
            except Exception:written=set(range(8))
            if op in ['cdq','cwd']:written={2}
            for reg in written-modeled:regs[reg]=leaf('write:%x:%s'%(i.address,k.GPRS[reg]))
            if 4 in written or a and a[0].type==1 and i.reg_name(a[0].reg)=='ss':stack=[]
            if collect:observations[i.address,'after']=(tuple(regs),dict(relations))
        return (tuple(regs),relations),observations
    while todo:
        block=todo.popleft();queued.discard(block);out,_=execute(block,incoming[block]);updates+=1
        if updates>maximum_updates:return dict(complete=False,reason='SSA_FIXED_POINT_BUDGET',updates=updates),{}
        for destination in succ.get(block,[]):
            edge=empty if destination<=block or destination in roots else out
            # Join CURRENT predecessor facts. Joining with an obsolete previous
            # iteration of this same edge permanently loses valid DIV aliases
            # when an upstream phi becomes more precise. No stale history is
            # a distinct execution entry.
            edge_states[destination][block]=edge
            merged=empty if destination in roots else None
            for predecessor_state in edge_states[destination].values():merged=join(merged,predecessor_state)
            if incoming.get(destination)!=merged:
                incoming[destination]=merged
                if destination not in queued:todo.append(destination);queued.add(destination)
    states={}
    for block,state in incoming.items():_,observations=execute(block,state,True);states.update(observations)
    return dict(complete=True,updates=updates,width=width,roots=len(roots),blocks=len(blocks),original_blocks=original_blocks,all_predecessor_slice=targets is not None,back_edges_havoced=True,
        join='Equal affine versions and identical DIV contracts over every modeled incoming edge',unresolved_indirect_jumps=len(graph['unknown']),
        all_indirect_entries_certified=False),states

def certify(graph,discoveries):
    output=[]
    for width in sorted({row['width'] for row in discoveries}):
        metadata,states=analyze(graph,width,targets=[row['rva_or_segment_offset'] for row in discoveries if row['width']==width])
        for row in discoveries:
            if row['width']!=width:continue
            pc=row['rva_or_segment_offset'];state=states.get(pc);relation=state[1].get(row['division_offset']) if state else None
            expected=tuple([('#',row['divisor']&((1<<width)-1))]) if row['divisor'] else ()
            valid=bool(metadata['complete'] and relation and relation['divisor']==expected and relation['saved_low_at_DIV'])
            output.append(dict(source_discovery=row,SSA=metadata,relation=relation,
                all_modeled_entries_have_successful_DIV_relation=valid,
                verdict='ALL_KNOWN_CFG_ENTRIES_RELATION_PROVED_INDIRECT_CLOSURE_PENDING' if valid else 'PRECONDITION_NOT_PROVED_ON_ALL_MODELED_ENTRIES',
                full_entry_certificate=False,whole_window_flags_memory_and_CPU_proof_pending=True,integration_approved=False))
    return output

def discover(graph,width=32):
    # Relations cannot survive a call, a new external root or a back edge.
    # Compute their possible forward region, then include ALL of its incoming
    # ancestors. This is a sound slice, not a selected execution path.
    blocks,succ=blocks_for(graph['ins'],graph['roots']);starts={at for at,chunk in blocks.items() if any(i.mnemonic in ['div','idiv'] and i.operands[0].size*8==width for i in chunk)}
    needed=set(starts);pending=list(starts)
    while pending:
        at=pending.pop();last=blocks[at][-1]
        if last.mnemonic.startswith('call') or last.mnemonic in ['lcall','int','sysenter','syscall']:continue
        for destination in succ.get(at,[]):
            if destination>at and destination not in graph['roots'] and destination not in needed:needed.add(destination);pending.append(destination)
    targets=[i.address for at in needed for i in blocks[at]]
    metadata,states=analyze(graph,width,targets=targets);rows=[];mask=(1<<width)-1
    if not metadata['complete']:return metadata,rows
    def plus(a,b,scale=1):
        if a is None or b is None:return None
        out=dict(a)
        for key,value in b:out[key]=(out.get(key,0)+value*scale)&mask
        return tuple(sorted((key,value) for key,value in out.items() if value))
    def multiply(a,c):return tuple((key,value*c&mask) for key,value in a if value*c&mask)
    for pc,i in graph['ins'].items():
        if i.mnemonic not in ['imul','mul','add','sub','lea','shl','sal','neg','inc','dec']:continue
        if not i.operands or i.operands[0].type!=1:continue
        alias=k.ALIASES.get(i.reg_name(i.operands[0].reg));before=states.get(pc);after=states.get((pc,'after'))
        if not alias or not before or not after or i.operands[0].size*8!=width:continue
        result=after[0][alias[0]]
        if result is None or result==before[0][alias[0]]:continue
        for division,relation in before[1].items():
            divisor=relation['divisor']
            if not divisor or len(divisor)!=1 or divisor[0][0]!='#':continue
            d=divisor[0][1];q,r,n=relation['q'],relation['r'],relation['dividend_low'];product=multiply(q,d)
            replacement=plus(n,product,-1);rname=r[0][0]
            def normalize(value):
                if value is None:return None
                out=();
                for key,c in value:out=plus(out,multiply(replacement,c) if key==rname else ((key,c),))
                return out
            normalized=normalize(result)
            targets=[('product_by_divisor',product),('product_by_negative_divisor',multiply(product,-1)),
                ('redundant_dividend_reconstruction',n),('repeated_remainder',replacement)]
            for family,target in targets:
                if normalized!=normalize(target):continue
                rows.append(dict(division_offset=division,division='idiv' if relation['signed'] else 'div',divisor=k.signed(d,width) if relation['signed'] else d,
                    width=width,segment=graph['segment'],rva_or_segment_offset=pc,file_offset=graph['file_offset'](pc),bytes=bytes(i.bytes).hex(),
                    assembly=i.mnemonic+' '+i.op_str,family=family,relation=relation,
                    available_dividend_low=[reg for index,reg in enumerate(k.GPRS) if normalize(before[0][index])==normalize(n)],
                    available_remainder=[reg for index,reg in enumerate(k.GPRS) if normalize(before[0][index])==normalize(r)],
                    available_quotient=[reg for index,reg in enumerate(k.GPRS) if normalize(before[0][index])==normalize(q)],
                    reusable_result_registers=[reg for index,reg in enumerate(k.GPRS) if reg!=k.GPRS[alias[0]] and normalize(before[0][index])==normalized],
                    all_modeled_entries_have_successful_DIV_relation=True,unknown_indirect_entries_certified=False,
                    status='SSA_RELATION_DISCOVERY_FULL_WINDOW_OBLIGATIONS_PENDING',integration_approved=False))
    return metadata,rows
