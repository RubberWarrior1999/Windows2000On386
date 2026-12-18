"""Bit-vector architectural model for prefix alternatives, including memory traces.

Every read has a distinct input symbol per instruction, not a value inferred
from a previous read of the same address. Stores/atomic groups remain observable.
Only literal-count shifts are modeled. Unsupported instructions fail closed.
"""
from boolean_v24 import *
from capstone import CS_MODE_16

def instructions(raw,mode=32):
    md=Cs(CS_ARCH_X86,CS_MODE_32 if mode==32 else CS_MODE_16);md.detail=True;ins=list(md.disasm(raw,0))
    if sum(i.size for i in ins)!=len(raw):raise ValueError('incomplete decode')
    return ins

@functools.lru_cache(maxsize=4096)
def execute(raw,mode=32):
    regs={r:z.BitVec(r,32) for r in GPRS};flags={f:z.Bool(f) for f in FLAGS};undefined=set();events=[];states=[]
    def put(f,v):flags[f]=v;undefined.discard(f)
    def uf(f,j):flags[f]=z.Bool(f'UF_{j}_{f}');undefined.add(f)
    def write_reg(i,o,value):
        name=i.reg_name(o.reg)
        if name not in FAMILIES:raise ValueError('non-GPR destination')
        family,shift=FAMILIES[name];width=o.size*8;value=z.Extract(width-1,0,value) if value.size()>width else z.ZeroExt(width-value.size(),value) if value.size()<width else value
        parts=[]
        if shift+width<32:parts.append(z.Extract(31,shift+width,regs[family]))
        parts.append(value)
        if shift:parts.append(z.Extract(shift-1,0,regs[family]))
        regs[family]=z.Concat(*parts) if len(parts)>1 else parts[0]
    def reg(i,rid,width=None):
        name=i.reg_name(rid)
        if name not in FAMILIES:raise ValueError('non-GPR source')
        family,shift=FAMILIES[name];n=width or (8 if name in ['al','ah','bl','bh','cl','ch','dl','dh'] else 32 if name.startswith('e') else 16)
        return regs[family] if n==32 else z.Extract(shift+n-1,shift,regs[family])
    def ea(i,o):
        mem=o.mem;bits=i.addr_size*8;value=BV(mem.disp,bits)
        for rid,scale in [(mem.base,1),(mem.index,mem.scale)]:
            if rid:value=value+reg(i,rid,bits)*scale
        base=i.reg_name(mem.base);idx=i.reg_name(mem.index);segment=i.reg_name(mem.segment) or ('ss' if (bits==32 and base in ['ebp','esp']) or bits==16 and 'bp' in [base,idx] else 'ds')
        return z.ZeroExt(32-bits,value) if bits<32 else value,segment
    for j,i in enumerate(instructions(raw,mode)):
        pre=[]
        for byte in i.bytes:
            if byte not in [0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3]:break
            pre.append(byte)
        if pre.count(0x66)>1 or pre.count(0x67)>1 or 0xf2 in pre or 0xf3 in pre:raise ValueError('duplicate/REP prefix group not modeled')
        op=i.mnemonic;a=i.operands;before=(dict(regs),dict(flags),set(undefined));addresses={n:ea(i,o) for n,o in enumerate(a) if o.type==xc.X86_OP_MEM};atomic=bool(0xf0 in i.prefix or op=='xchg' and addresses)
        if op.startswith('lock '):op=op[5:]
        if 0xf0 in pre and (not a or a[0].type!=xc.X86_OP_MEM or op not in ['and','or','xor','add','sub','inc','dec','neg','not','xchg']):raise ValueError('illegal/unproved LOCK form')
        if op in ['nop']:states.append((i.address+i.size,dict(regs),dict(flags),set(undefined)));continue
        if op not in ['mov','movzx','movsx','lea','and','or','xor','not','test','cmp','add','sub','inc','dec','neg','shl','sal','shr','sar','rol','ror','xchg']:raise ValueError('unsupported '+op)
        def read(n):
            o=a[n]
            if o.type==X86_OP_REG:return reg(i,o.reg,o.size*8)
            if o.type==X86_OP_IMM:return BV(o.imm,o.size*8)
            if o.type!=xc.X86_OP_MEM:raise ValueError('unsupported operand')
            addr,seg=addresses[n];value=z.BitVec(f'MEM_{j}_{n}_{o.size}',o.size*8);events.append(dict(kind='read',instruction=j,width=o.size,address=addr,segment=seg,atomic=atomic,value=value));return value
        def write(n,value):
            o=a[n]
            if o.type==X86_OP_REG:write_reg(i,o,value)
            else:
                addr,seg=addresses[n];events.append(dict(kind='write',instruction=j,width=o.size,address=addr,segment=seg,atomic=atomic,value=value))
        def szp(value):
            put('ZF',value==0);put('SF',z.Extract(value.size()-1,value.size()-1,value)==1);put('PF',z.Not(reduce(z.Xor,[z.Extract(k,k,value)==1 for k in range(8)])))
        if op=='lea':
            v=addresses[1][0];write(0,v)
        elif op=='mov':write(0,read(1))
        elif op in ['movzx','movsx']:
            value=read(1);n=a[0].size*8-value.size()
            if n<0:raise ValueError('bad extension width')
            write(0,(z.ZeroExt if op=='movzx' else z.SignExt)(n,value))
        elif op=='xchg':
            x,y=read(0),read(1);write(0,y);write(1,x)
        else:
            x=read(0);width=x.size();y=read(1) if len(a)>1 else None
            if y is not None and y.size()!=width:y=z.Extract(width-1,0,y) if y.size()>width else z.SignExt(width-y.size(),y)
            if op=='not':write(0,~x)
            elif op in ['and','or','xor','test']:
                value=x&y if op in ['and','test'] else x|y if op=='or' else x^y
                if op!='test':write(0,value)
                szp(value);put('CF',z.BoolVal(False));put('OF',z.BoolVal(False));uf('AF',j)
            elif op in ['add','sub','cmp','inc','dec','neg']:
                original=x;left=BV(0,width) if op=='neg' else x;right=BV(1,width) if op in ['inc','dec'] else x if op=='neg' else y;subtract=op in ['sub','cmp','dec','neg'];value=left-right if subtract else left+right
                if op!='cmp':write(0,value)
                szp(value);put('AF',z.Extract(4,4,left^right^value)==1)
                if op not in ['inc','dec']:put('CF',z.ULT(left,right) if subtract else z.ULT(value,left))
                sl=z.Extract(width-1,width-1,left);sr=z.Extract(width-1,width-1,right);sv=z.Extract(width-1,width-1,value);put('OF',z.And(sl!=sr,sv!=sl) if subtract else z.And(sl==sr,sv!=sl))
            else:
                if len(a)!=2 or a[1].type!=X86_OP_IMM:raise ValueError('variable-count shift')
                count=a[1].imm&31
                if not count:pass
                elif op in ['rol','ror']:
                    count%=width
                    if count:
                        value=z.RotateLeft(x,count) if op=='rol' else z.RotateRight(x,count);write(0,value);put('CF',z.Extract(0,0,value)==1 if op=='rol' else z.Extract(width-1,width-1,value)==1)
                        if (a[1].imm&31)==1:put('OF',z.Xor(z.Extract(width-1,width-1,value)==1,flags['CF']) if op=='rol' else z.Extract(width-1,width-1,value)!=z.Extract(width-2,width-2,value))
                        else:uf('OF',j)
                    else:raise ValueError('width-multiple rotate requires precise CF semantics')
                else:
                    if count>width:raise ValueError('oversize shift CF contract not modeled')
                    value=x<<count if op in ['shl','sal'] else z.LShR(x,count) if op=='shr' else x>>count;write(0,value);szp(value);uf('AF',j)
                    if count<=width:put('CF',z.Extract(width-count,width-count,x)==1 if op in ['shl','sal'] else z.Extract(count-1,count-1,x)==1)
                    else:uf('CF',j)
                    if count==1:put('OF',z.Xor(z.Extract(width-1,width-1,value)==1,flags['CF']) if op in ['shl','sal'] else z.Extract(width-1,width-1,x)==1 if op=='shr' else z.BoolVal(False))
                    else:uf('OF',j)
        states.append((i.address+i.size,dict(regs),dict(flags),set(undefined)))
    return dict(states=states,events=events,regs=regs,flags=flags,undefined=undefined)

@functools.lru_cache(maxsize=30000)
def equivalent(old,new,mode=32):
    try:a=execute(old,mode);b=execute(new,mode)
    except (ValueError,z.Z3Exception) as e:return dict(proved=False,reason='model unsupported',detail=str(e))
    if [s[0] for s in a['states']]!=[s[0] for s in b['states']]:return dict(proved=False,reason='instruction boundaries differ')
    obligations=[]
    for index,(x,y) in enumerate(zip(a['states'],b['states'])):
        if x[3]!=y[3]:return dict(proved=False,reason='defined/undefined flag contracts differ',boundary=x[0],old_undefined=sorted(x[3]),new_undefined=sorted(y[3]))
        terms=[x[1][r]!=y[1][r] for r in GPRS]+[x[2][f]!=y[2][f] for f in FLAGS if f not in x[3]];obligations.append(z.Or(*terms))
    if len(a['events'])!=len(b['events']):return dict(proved=False,reason='memory access count differs')
    for x,y in zip(a['events'],b['events']):
        if any(x[k]!=y[k] for k in ['kind','instruction','width','segment','atomic']):return dict(proved=False,reason='memory width/order/segment/atomicity differs')
        obligations.extend([x['address']!=y['address'],x['value']!=y['value']])
    solver=z.Solver();solver.set(timeout=1500);solver.add(z.Or(*obligations));status=solver.check()
    if status==z.sat:
        m=solver.model();return dict(proved=False,reason='architectural counterexample',counterexample={str(d):str(m[d]) for d in m.decls()})
    if status!=z.unsat:return dict(proved=False,reason='solver resource limit')
    feasible=z.Solver();feasible.set(timeout=1500);sat=feasible.check()==z.sat
    return dict(proved=sat,reason='UNSAT architectural difference at every boundary and memory event' if sat else 'unsatisfiable precondition',all_256_GPR_bits=True,preconditions_satisfiable=sat,boundaries=[s[0] for s in a['states']],memory_events=len(a['events']),no_dead_register_or_flag_assumption=True,undefined_flag_contracts_equal=True,solver=z.get_version_string())
