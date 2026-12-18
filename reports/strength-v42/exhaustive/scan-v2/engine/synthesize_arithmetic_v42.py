"""Bounded, register-preserving 386 constant-multiply synthesis.

Backward addition chains and signed binary decompositions. Search bounds are
explicit: four operations, at most 12 bytes, at most 40 Pareto recipes/state.
No padding, detours, CPU tests, extra scratch GPRs or double-width contracts.
Coefficients are exact integers; low-width truncation is independently tested.
"""
from functools import lru_cache
import direct_386_backend as d
import rewrite_blocks_386 as blocks

MANUAL='https://www.scs.stanford.edu/05au-cs240c/lab/i386/IMUL.htm'
REQUESTED=(0,1,-1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,63,64,65,127,128,129,160,200,240,255,256,257,320,480,512,640,768,800,960,1024,1280,4096,65536)

@lru_cache(maxsize=50000)
def encoded(text):
    raw=d.asm(text,0)
    ins=list(d.MD.disasm(raw,0));assert sum(x.size for x in ins)==len(raw)
    cycles=0
    for x in ins:
        assert x.mnemonic in ('lea','mov','add','sub','shl','neg','not','and','or','xor','inc','dec')
        assert x.mnemonic=='lea' or all(a.type!=d.X86_OP_MEM for a in x.operands)
        if x.mnemonic=='lea':assert x.reg_name(x.operands[1].mem.index)!='esp'
        cycles+=3 if x.mnemonic=='shl' else 2
    return raw,cycles,len(ins)

def signed(n,width):
    n&=(1<<width)-1
    return n-(1<<width) if n&(1<<(width-1)) else n

def imul_cycles(n):
    # Manual early-out estimate, not the fixed 86Box interpreter timings.
    n=abs(n)
    return max((n-1).bit_length() if n else 0,3)+6

@lru_cache(maxsize=3000)
def synthesize(factor,dst='eax',src='ecx',width=32,max_bytes=12,max_ops=4):
    assert width in (16,32)
    df=blocks.FAMILIES[dst][0];sf=blocks.FAMILIES[src][0]
    assert df!='esp' and sf!='esp'
    immutable=dst!=src
    # No two ordinary operations fit three bytes. The sole explicit exception
    # in this grammar is NOT+INC for -1. Avoid exploring impossible chains.
    if max_bytes<=3:max_ops=min(max_ops,2 if factor==-1 and width==32 else 1)
    elif max_bytes<=5:max_ops=min(max_ops,2)
    def lea(expression):return f'lea {dst},[{expression}]'
    def prune(rows):
        unique={tuple(seq):coeff for seq,coeff in rows};result=[]
        for seq,coeff in unique.items():
            if not seq:result.append((seq,coeff,0,0));continue
            raw,cycles,ops=encoded(';'.join(seq))
            if len(raw)<=max_bytes and ops<=max_ops:result.append((seq,coeff,len(raw),cycles))
        # Do not merge flag-distinct final operations. They can have different
        # live CF/OF obligations even with identical byte/cycle costs.
        result.sort(key=lambda r:(len(r[0]),r[3],r[2],r[0]))
        kept=[]
        for row in result:
            signature=row[0][-1].split()[0] if row[0] else ''
            if any((x[0][-1].split()[0] if x[0] else '')==signature and x[2]==row[2] and x[3]<=row[3] and len(x[0])<=len(row[0]) for x in kept):continue
            kept.append(row)
        return [(x[0],x[1]) for x in kept[:40]]
    @lru_cache(maxsize=None)
    def solve(n,depth):
        rows=[]
        if n==1:
            rows.append(([] if not immutable else [f'mov {dst},{src}'],1))
            if not immutable:rows += [([f'or {dst},0'],1),([f'and {dst},{dst}'],1)]
        if n==0:rows += [([f'xor {dst},{dst}'],0),([f'and {dst},0'],0),([f'sub {dst},{dst}'],0)]
        if n==-1:rows.append((([] if not immutable else [f'mov {dst},{src}'])+[f'not {dst}',f'inc {dst}'],-1))
        if n in (2,3,5,9):
            rows.append(([lea(f'{sf}+{sf}*{n-1}')],n))
        if n in (4,8):rows.append(([lea(f'{sf}*{n}')],n))
        if n>0 and n&(n-1)==0 and n!=1:
            shift=n.bit_length()-1
            if shift<width:rows.append((([] if not immutable else [f'mov {dst},{src}'])+[f'shl {dst},{shift}'],n))
        if depth==0:return tuple((tuple(s),v) for s,v in prune(rows))
        def extend(q,op):
            if q==n or abs(q)>max(abs(factor)*2+8,1024):return
            for sequence,_ in solve(q,depth-1):rows.append((list(sequence)+[op],n))
        if n<0:extend(-n,f'neg {dst}')
        if n>0:
            for shift in range(1,width):
                scale=1<<shift
                if n%scale==0:
                    extend(n//scale,f'shl {dst},{shift}')
                    if shift==1:extend(n//2,f'add {dst},{dst}')
            for scale in (2,3,5,9):
                if n%scale==0:extend(n//scale,lea(f'{df}+{df}*{scale-1}'))
            if immutable:
                extend(n-1,f'add {dst},{src}')
                extend(n+1,f'sub {dst},{src}')
                for scale in (1,2,4,8):
                    if (n-1)%scale==0:extend((n-1)//scale,lea(f'{sf}+{df}*{scale}'))
                    extend(n-scale,lea(f'{df}+{sf}*{scale}'))
        return tuple((tuple(s),v) for s,v in prune(rows))
    rows=[]
    for seq,value in solve(factor,max_ops-1):
        if not seq:continue  # Removing bytes would need a separate layout proof.
        raw,cycles,ops=encoded(';'.join(seq))
        rows.append(dict(asm=list(seq),bytes=raw.hex(),size=len(raw),cycles_80386=cycles,operations=ops,
            coefficient=value,operand_bits=width,dst=dst,source=src,extra_scratch_registers=[],
            only_register_operations=True,no_padding_or_detour=True))
    return tuple(sorted(rows,key=lambda r:(r['operations']!=1,r['cycles_80386'],r['size'],r['operations'],r['asm'])))

def differing_defined_flags(factor,recipe,dst,src):
    """Preserve defined flags, and do not expose newly changed undefined flags.

    IMUL leaves PF/AF/ZF/SF architecturally undefined. The measured interpreter
    retains them, so arithmetic recipes must also prove these flags unobserved.
    LEA/MOV do not introduce that additional difference.
    """
    seq=recipe['asm'];last=seq[-1];need={'CF','OF'}
    if any(x.split()[0] not in ('lea','mov','not') for x in seq):need|={'PF','AF','ZF','SF'}
    if factor==0 and len(seq)==1 and last.split()[0] in ('xor','sub','and'):need-={'CF','OF'}
    if factor==1 and last.split()[0] in ('and','or'):need-={'CF','OF'}
    if factor==-1 and len(seq)==1 and last==f'neg {dst}':need.discard('OF')
    if factor==2 and dst==src and len(seq)==1 and last in (f'add {dst},{dst}',f'shl {dst},1'):need.discard('OF')
    return need
