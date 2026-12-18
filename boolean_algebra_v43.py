"""Bit-vector semantics for register-only Boolean windows; no binary mutation.

Undefined arithmetic flags remain explicit obligations, never constants silently
invented by the prover. Memory/LOCK operations and ESP writes are not rewrites.
"""
import sys, functools,random
from functools import reduce
from pathlib import Path
import direct_386_backend as d
sys.path.insert(0,str(d.R.parent/'server2003-arithmetic-v13/tools'))
import z3 as z
from capstone.x86_const import X86_OP_REG,X86_OP_IMM
from rewrite_blocks_386 import FAMILIES

GPRS=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
FLAGS=('CF','PF','AF','ZF','SF','OF')
OPS={'mov','movzx','movsx','and','or','xor','not','test','cmp','bswap','bt','bts','btr','btc','shl','shr','rol','ror','xchg'}
BV=lambda x,n:z.BitVecVal(x&((1<<n)-1),n)

def decode(raw,at=0):return list(d.MD.disasm(raw,at))

@functools.lru_cache(maxsize=12000)
def model(raw):
    regs={r:z.BitVec(r,32) for r in GPRS};flags={f:z.Bool(f) for f in FLAGS};undefined=set()
    def read(i,o):
        if o.type==X86_OP_IMM:return BV(o.imm,o.size*8)
        if o.type!=X86_OP_REG:raise ValueError('memory/side-effect operand')
        name=i.reg_name(o.reg)
        if name not in FAMILIES:raise ValueError('non-GPR')
        family,shift=FAMILIES[name];return z.Extract(shift+o.size*8-1,shift,regs[family])
    def write(i,o,value):
        family,shift=FAMILIES[i.reg_name(o.reg)];width=o.size*8
        if family=='esp':raise ValueError('stack pointer mutation')
        parts=[]
        if shift+width<32:parts.append(z.Extract(31,shift+width,regs[family]))
        parts.append(value)
        if shift:parts.append(z.Extract(shift-1,0,regs[family]))
        regs[family]=z.Concat(*parts) if len(parts)>1 else parts[0]
    def setflag(f,value):flags[f]=value;undefined.discard(f)
    def undef(*fs):undefined.update(fs)
    def resultflags(v):
        setflag('ZF',v==0);setflag('SF',z.Extract(v.size()-1,v.size()-1,v)==1)
        byte=z.Extract(7,0,v);setflag('PF',z.Not(reduce(z.Xor,[z.Extract(j,j,byte)==1 for j in range(8)])))
    ins=decode(raw)
    if sum(i.size for i in ins)!=len(raw):raise ValueError('incomplete decoding')
    for i in ins:
        op=i.mnemonic;a=i.operands
        if op not in OPS or any(o.type not in (X86_OP_REG,X86_OP_IMM) for o in a):raise ValueError('faulting, privileged or unsupported instruction')
        if any(i.prefix):
            if any(q not in (0,0x66) for q in i.prefix):raise ValueError('prefix/segment/LOCK obligation')
        x=read(i,a[0]);width=x.size();y=read(i,a[1]) if len(a)>1 else None
        if y is not None and y.size()!=width and op not in ('movzx','movsx','bt','bts','btr','btc','shl','shr','rol','ror'):y=z.Extract(width-1,0,y) if y.size()>width else z.SignExt(width-y.size(),y)
        if op=='mov':write(i,a[0],y)
        elif op in ('movzx','movsx'):write(i,a[0],(z.ZeroExt if op=='movzx' else z.SignExt)(width-y.size(),y))
        elif op=='xchg':write(i,a[0],y);write(i,a[1],x)
        elif op=='not':write(i,a[0],~x)
        elif op=='bswap':
            if width!=32:raise ValueError('undefined operand-size BSWAP')
            write(i,a[0],z.Concat(*[z.Extract(j+7,j,x) for j in range(0,32,8)]))
        elif op in ('and','or','xor','test'):
            value=(x&y) if op in ('and','test') else (x|y) if op=='or' else (x^y)
            if op!='test':write(i,a[0],value)
            resultflags(value);setflag('CF',z.BoolVal(False));setflag('OF',z.BoolVal(False));undef('AF')
        elif op=='cmp':
            v=x-y;resultflags(v);setflag('CF',z.ULT(x,y));setflag('OF',z.And(z.Extract(width-1,width-1,x)!=z.Extract(width-1,width-1,y),z.Extract(width-1,width-1,v)!=z.Extract(width-1,width-1,x)))
            setflag('AF',z.Extract(4,4,x^y^v)==1)
        elif op in ('bt','bts','btr','btc'):
            index=z.ZeroExt(width-y.size(),y) if y.size()<width else y
            if index.size()>width:index=z.Extract(width-1,0,index)
            mask=BV(1,width)<<(index&BV(width-1,width));setflag('CF',(x&mask)!=0);undef('OF','SF','AF','PF')
            if op!='bt':write(i,a[0],x|mask if op=='bts' else x&~mask if op=='btr' else x^mask)
        elif op in ('shl','shr','rol','ror'):
            if a[1].type!=X86_OP_IMM:raise ValueError('variable shift: separate path/count proof')
            n=a[1].imm&31;original_count=n
            if not n:continue
            if op in ('rol','ror'):
                n%=width
                if not n:continue
                value=z.RotateLeft(x,n) if op=='rol' else z.RotateRight(x,n);write(i,a[0],value)
                setflag('CF',z.Extract(0,0,value)==1 if op=='rol' else z.Extract(width-1,width-1,value)==1)
                if original_count==1:setflag('OF',z.Xor(z.Extract(width-1,width-1,value)==1,flags['CF']) if op=='rol' else z.Extract(width-1,width-1,value)!=z.Extract(width-2,width-2,value))
                else:undef('OF')
            else:
                value=x<<n if op=='shl' else z.LShR(x,n);write(i,a[0],value);resultflags(value);undef('AF')
                if n<=width:setflag('CF',z.Extract(width-n,width-n,x)==1 if op=='shl' else z.Extract(n-1,n-1,x)==1)
                else:undef('CF')
                if n==1:setflag('OF',z.Xor(z.Extract(width-1,width-1,value)==1,flags['CF']) if op=='shl' else z.Extract(width-1,width-1,x)==1)
                else:undef('OF')
    return regs,flags,undefined

def unsat(expr):
    expr=z.simplify(expr)
    if z.is_false(expr):return True
    s=z.Solver();s.set(timeout=1500);s.add(expr);return s.check()==z.unsat

@functools.lru_cache(maxsize=50000)
def fingerprint(raw):
    """Fast counterexample filter only. Equality here never authorizes a plan."""
    result=[];rng=random.Random(4301)
    for seed in range(3):
        regs={r:rng.getrandbits(32) for r in GPRS}
        for i in decode(raw):
            op=i.mnemonic;a=i.operands
            def read(o):
                if o.type==X86_OP_IMM:return o.imm&((1<<(o.size*8))-1)
                if o.type!=X86_OP_REG:raise ValueError('memory')
                f,s=FAMILIES[i.reg_name(o.reg)];return (regs[f]>>s)&((1<<(o.size*8))-1)
            def write(o,v):
                f,s=FAMILIES[i.reg_name(o.reg)];mask=(1<<(o.size*8))-1
                if f=='esp':raise ValueError('stack')
                regs[f]=(regs[f]&~(mask<<s))|((v&mask)<<s)
            x=read(a[0]);y=read(a[1]) if len(a)>1 else None;w=a[0].size*8;mask=(1<<w)-1
            if op in ('test','cmp','bt'):pass
            elif op in ('mov','movzx'):write(a[0],y)
            elif op=='movsx':
                n=a[1].size*8;write(a[0],y-(1<<n) if y&(1<<(n-1)) else y)
            elif op=='not':write(a[0],~x)
            elif op=='and':write(a[0],x&y)
            elif op=='or':write(a[0],x|y)
            elif op=='xor':write(a[0],x^y)
            elif op=='xchg':write(a[0],y);write(a[1],x)
            elif op=='bswap':write(a[0],int.from_bytes(x.to_bytes(4,'little'),'big'))
            elif op in ('bts','btr','btc'):
                bit=1<<(y&(w-1));write(a[0],x|bit if op=='bts' else x&~bit if op=='btr' else x^bit)
            elif op in ('shl','shr','rol','ror'):
                if a[1].type!=X86_OP_IMM:raise ValueError('variable shift')
                n=y&31
                if op=='shl':write(a[0],x<<n)
                elif op=='shr':write(a[0],x>>n)
                else:
                    n%=w
                    if n:write(a[0],((x<<n)|(x>>(w-n))) if op=='rol' else ((x>>n)|(x<<(w-n))))
            else:raise ValueError(op)
        result.extend(regs[r] for r in GPRS)
    return tuple(result)

@functools.lru_cache(maxsize=100000)
def prove(old,new):
    if fingerprint(old)!=fingerprint(new):return None
    a,af,au=model(old);b,bf,bu=model(new)
    if not unsat(z.Or(*[a[r]!=b[r] for r in GPRS])):return None
    needed=[]
    for f in FLAGS:
        # Even undefined flags require a kill before exposure. An identical
        # whole window is exempt, but transformed undefined states are not.
        if f in au|bu or not unsat(af[f]!=bf[f]):needed.append(f)
    return dict(all_256_GPR_bits_equivalent=True,flags_requiring_kill=needed,old_undefined=sorted(au),new_undefined=sorted(bu),solver='Z3 '+z.get_version_string(),result='UNSAT: register inequivalence')

def instruction_text(i):return i.mnemonic+' '+i.op_str

def proposals(ins):
    """Bounded templates plus symbolic deletion; no observational dead-GPR assumptions."""
    raw=b''.join(bytes(i.bytes) for i in ins);seen={raw};answer=[]
    def add(identity,body):
        try:new=body if isinstance(body,bytes) else d.asm(body,0) if body else b''
        except Exception:return
        if new in seen or len(new)>=len(raw):return
        seen.add(new)
        try:proof=prove(raw,new)
        except (ValueError,z.Z3Exception):return
        if proof:answer.append(dict(identity=identity,new_bytes=new.hex(),new_asm=[instruction_text(i) for i in decode(new)],proof=proof,bytes_saved=len(raw)-len(new)))
    # Idempotence, double negation, cancellation and redundant TEST/CMP. The
    # symbolic proof includes every auxiliary register and every partial write.
    for n in range(len(ins)):
        add('symbolic redundant-operation elimination',b''.join(bytes(i.bytes) for k,i in enumerate(ins) if k!=n))
    first,last=ins[0],ins[-1]
    if len(ins)==2 and first.mnemonic==last.mnemonic and first.mnemonic in ('not','bswap') and first.op_str==last.op_str:add('double negation / inverse byte permutation','')
    if len(ins)==2 and first.mnemonic==last.mnemonic and first.mnemonic in ('and','or','xor'):
        x,y=first.operands,last.operands
        if x[0].type==y[0].type==X86_OP_REG and x[1].type==y[1].type==X86_OP_IMM and x[0].reg==y[0].reg:
            v=x[1].imm&y[1].imm if first.mnemonic=='and' else x[1].imm|y[1].imm if first.mnemonic=='or' else x[1].imm^y[1].imm
            add('mask combination / associativity',f'{first.mnemonic} {first.reg_name(x[0].reg)}, {v&((1<<(x[0].size*8))-1)}')
    if len(ins)==3 and first.mnemonic==last.mnemonic and first.op_str==last.op_str:
        mid=ins[1];a=mid.operands
        if first.mnemonic=='not' and mid.mnemonic in ('and','or','xor') and a[0].type==X86_OP_REG and first.operands[0].reg==a[0].reg and a[1].type==X86_OP_IMM:
            op={'and':'or','or':'and','xor':'xor'}[mid.mnemonic];mask=(1<<(a[0].size*8))-1;v=(~a[1].imm)&mask if mid.mnemonic!='xor' else a[1].imm&mask
            add('De Morgan / complement conjugation',f'{op} {mid.reg_name(a[0].reg)}, {v}')
        if first.mnemonic=='bswap' and mid.mnemonic in ('and','or','xor') and a[0].type==X86_OP_REG and a[0].reg==first.operands[0].reg and a[1].type==X86_OP_IMM:
            v=int.from_bytes((a[1].imm&0xffffffff).to_bytes(4,'little'),'big');add('BSWAP commutation with logical mask',f'{mid.mnemonic} {mid.reg_name(a[0].reg)}, {v}')
    return answer
