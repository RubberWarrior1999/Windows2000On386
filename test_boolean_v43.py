"""SMT laws, actual-register semantics, partial registers and fault counterexamples."""
import json,random,collections
import direct_386_backend as d
import boolean_algebra_v43 as q
from unicorn import *
from unicorn.x86_const import *
from audit_strength_v42 import flag_proof
z=q.z;O=d.R/'reports/boolean-v43';BITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)
REGS=dict(eax=UC_X86_REG_EAX,ebx=UC_X86_REG_EBX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI,ebp=UC_X86_REG_EBP,esp=UC_X86_REG_ESP)

def native(raw,values,flags=0x202,fault=False):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,4096);u.mem_write(0x10000,raw)
    for r,v in values.items():u.reg_write(REGS[r],v)
    u.reg_write(UC_X86_REG_EFLAGS,flags);event=[]
    def bad(cpu,kind,at,n,value,_):event.append(dict(kind=kind,address=at,eip=cpu.reg_read(UC_X86_REG_EIP),registers={r:cpu.reg_read(reg) for r,reg in REGS.items()},flags=cpu.reg_read(UC_X86_REG_EFLAGS)));return False
    u.hook_add(UC_HOOK_MEM_INVALID,bad)
    try:u.emu_start(0x10000,0x10000+len(raw),count=100)
    except UcError:
        if not fault or not event:raise
    return {r:u.reg_read(reg) for r,reg in REGS.items()},u.reg_read(UC_X86_REG_EFLAGS),event

def main():
    O.mkdir(exist_ok=True);counts=collections.Counter();laws=[]
    for width in (8,16,32):
        x,y,w=z.BitVecs('x y w',width);ones=q.BV(-1,width);zero=q.BV(0,width)
        pairs=[('De Morgan AND',~(x&y),(~x)|(~y)),('De Morgan OR',~(x|y),(~x)&(~y)),('double negation',~~x,x),
            ('idempotent AND',x&x,x),('idempotent OR',x|x,x),('absorption AND',x&(x|y),x),('absorption OR',x|(x&y),x),
            ('complement AND',x&~x,zero),('complement OR',x|~x,ones),('identity AND',x&ones,x),('identity OR',x|zero,x),
            ('domination AND',x&zero,zero),('domination OR',x|ones,ones),('associative AND',(x&y)&w,x&(y&w)),('associative OR',(x|y)|w,x|(y|w)),
            ('commutative AND',x&y,y&x),('commutative OR',x|y,y|x),('distributive AND',x&(y|w),(x&y)|(x&w)),('distributive OR',x|(y&w),(x|y)&(x|w)),
            ('XOR cancellation',(x^y)^y,x),('XOR complement',x^ones,~x),('implication',~x|y,~(x&~y)),('biconditional',~(x^y),(x&y)|(~x&~y)),
            ('conditional mask',(x&w)|(y&~w),y^((x^y)&w))]
        for name,a,b in pairs:
            assert q.unsat(a!=b);laws.append(dict(law=name,bits=width,result='UNSAT',scope='scalar bit-vector value; not an instruction/flag/memory proof'));counts['SMT_scalar_laws']+=1
    examples=[('not eax;not eax','',True),('and eax,255;and eax,15','and eax,15',True),('not eax;and eax,0xffffff00;not eax','or eax,255',True),
        ('bswap eax;xor eax,0xff;bswap eax','xor eax,0xff000000',True),('and ah,15;and ah,3','and ah,3',True),
        ('xor ax,255;xor ax,255','',True),('bts eax,3;bts eax,3','bts eax,3',True),('btc eax,3;btc eax,3','',True),
        ('and eax,255','and ax,255',False),('xor ah,ah','xor eax,eax',False),('mov edx,eax;or edx,1','or eax,1',False)]
    instruction_proofs=[]
    for old,new,ok in examples:
        a=d.asm(old,0) if old else b'';b=d.asm(new,0) if new else b'';proof=q.prove(a,b);assert bool(proof)==ok,(old,new,proof)
        if old.startswith('bts'):assert 'CF' in proof['flags_requiring_kill']
        instruction_proofs.append(dict(old=old,new=new,register_equivalent=ok,proof=proof));counts['instruction_SMT_proofs_and_counterexamples']+=1
    sequences=['and eax,0xff00ff00;or ax,0x1234;xor ah,0x93','not ebx;and bx,0x1234;xor bl,bl','bswap eax;shr eax,16;test ax,ax',
        'mov edx,eax;xor dh,0xff;not dx','bts eax,3;btr eax,5;btc ax,1','bt ecx,edx;cmp ax,bx','rol eax,7;ror ax,3;not ah',
        'shl ax,17;shr al,3','cmp ax,bx;movzx edx,al','cmp eax,ebx;movsx edx,ah','rol ax,17;xor al,3','xchg al,ah;bswap edx']
    rng=random.Random(43)
    for seq in sequences:
        raw=d.asm(seq,0);rs,fs,undefined=q.model(raw)
        for seed in range(24):
            values={r:rng.getrandbits(32) for r in REGS};flags=(0x202,0xed7,2,0x447)[seed%4]
            substitutions=[(z.BitVec(r,32),q.BV(v,32)) for r,v in values.items()]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in BITS.items()]
            got,gf,event=native(raw,values,flags)
            for r,expr in rs.items():assert got[r]==z.simplify(z.substitute(expr,*substitutions)).as_long(),(seq,r)
            for f,expr in fs.items():
                if f in undefined:continue
                expected=z.is_true(z.simplify(z.substitute(expr,*substitutions)));assert bool(gf&(1<<BITS[f]))==expected,(seq,f,hex(gf))
            counts['Unicorn_defined_flags_full_GPR_differentials']+=1
    # Both endpoint values agree if the intervening load succeeds. On #PF the
    # original frame exposes BSWAP/not state, hence cancellation is rejected.
    frames=[]
    for first in ('bswap eax','not eax'):
        original=d.asm(first+';mov edx,[ecx];'+first,0x10000);replacement=d.asm('mov edx,[ecx]',0x10000)
        values={r:0 for r in REGS};values.update(eax=0x12345678,ecx=0x45000000)
        a=native(original,values,fault=True)[2];b=native(replacement,values,fault=True)[2]
        assert a and b and a[0]['registers']['eax']!=b[0]['registers']['eax']
        frames.append(dict(first=first,original=a[0],attempted_cancellation=b[0],status='REJECTED_INTERMEDIATE_EXCEPTION_STATE'));counts['intermediate_page_fault_counterexamples']+=1
    result=dict(status='PASS',counts=dict(counts),total=sum(counts.values()),z3_version=z.get_version_string(),laws=laws,instruction_proofs=instruction_proofs,
        fault_counterexamples=frames,undefined_flags_never_assumed_zero=True,memory_or_LOCK_transformations_not_authorized=True,visible_windows=False)
    (O/'semantic-tests.json').write_text(json.dumps(result,indent=2)+'\n');print('BOOLEAN TESTS PASS',dict(counts),flush=True)

if __name__=='__main__':main()
