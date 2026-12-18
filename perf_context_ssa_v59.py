"""Bounded dual SSA after XCHG proposals, with conditional paths and aliases.

Normal convergence is separate from source entries, instruction fetch, and the
replacement's own memory-fault contract. Undefined flags are not guessed equal.
"""
import collections,hashlib,json
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import O
from portable_arithmetic_proofs_v56 import dependency
z=dependency('z3');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
GPRS=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];FLAGS=['CF','PF','AF','ZF','SF','OF']
ALIASES={r:(r,32,0) for r in GPRS}
for full,low,lo,hi in [('eax','ax','al','ah'),('ecx','cx','cl','ch'),('edx','dx','dl','dh'),('ebx','bx','bl','bh')]:
    ALIASES.update({low:(full,16,0),lo:(full,8,0),hi:(full,8,8)})
for a,b in [('sp','esp'),('bp','ebp'),('si','esi'),('di','edi')]:ALIASES[a]=(b,16,0)

def get(regs,name):
    full,w,s=ALIASES[name];return z.Extract(s+w-1,s,regs[full]) if w<32 else regs[full]
def put(regs,name,value):
    full,w,s=ALIASES[name];assert value.size()==w
    if w==32:regs[full]=z.simplify(value);return
    mask=((1<<w)-1)<<s;regs[full]=z.simplify((regs[full]&z.BitVecVal(~mask&0xffffffff,32))|(z.ZeroExt(32-w,value)<<s))
def parity(v):return z.Extract(0,0,sum([z.ZeroExt(7,z.Extract(i,i,v)) for i in range(8)]))==0
def condition(m,f):
    m=m.removeprefix('j');C,P,Z,S,O=f['CF'],f['PF'],f['ZF'],f['SF'],f['OF']
    table={'e':Z,'z':Z,'ne':z.Not(Z),'nz':z.Not(Z),'b':C,'c':C,'nae':C,'ae':z.Not(C),'nb':z.Not(C),'nc':z.Not(C),'be':z.Or(C,Z),'na':z.Or(C,Z),'a':z.Not(z.Or(C,Z)),'nbe':z.Not(z.Or(C,Z)),'s':S,'ns':z.Not(S),'o':O,'no':z.Not(O),'p':P,'pe':P,'np':z.Not(P),'po':z.Not(P),'l':S!=O,'nge':S!=O,'ge':S==O,'nl':S==O,'le':z.Or(Z,S!=O),'ng':z.Or(Z,S!=O),'g':z.And(z.Not(Z),S==O),'nle':z.And(z.Not(Z),S==O)}
    if m not in table:raise ValueError('Unsupported condition '+m)
    return table[m]

def step(ins,regs,flags,side):
    regs=dict(regs);flags=dict(flags);a=ins.operands;m=ins.mnemonic
    def read(o,width=None):
        if o.type==cs.x86.X86_OP_REG:return get(regs,ins.reg_name(o.reg))
        if o.type==cs.x86.X86_OP_IMM:return z.BitVecVal(o.imm,(width or o.size*8))
        raise ValueError('Memory operand')
    def dst(v):put(regs,ins.reg_name(a[0].reg),v)
    def undef(name):return z.Bool(f'{side}_undefined_{name}_{ins.address}')
    def arith(x,y,v,sub):
        w=x.size();sx=z.Extract(w-1,w-1,x)==1;sy=z.Extract(w-1,w-1,y)==1;sv=z.Extract(w-1,w-1,v)==1
        flags.update(CF=z.ULT(x,y) if sub else z.ULT(v,x),PF=parity(v),AF=z.Extract(4,4,x^y^v)==1,ZF=v==0,SF=sv,OF=z.And(sx!=sy if sub else sx==sy,sv!=sx))
    if m=='mov':dst(read(a[1],a[0].size*8))
    elif m in ['movzx','movsx']:
        v=read(a[1]);dst((z.ZeroExt if m=='movzx' else z.SignExt)(a[0].size*8-v.size(),v))
    elif m=='lea':
        mem=a[1].mem;v=z.BitVecVal(mem.disp&0xffffffff,32)
        for reg,k in [(mem.base,1),(mem.index,mem.scale)]:
            if reg:
                t=get(regs,ins.reg_name(reg));v+=z.ZeroExt(32-t.size(),t)*k
        if ins.addr_size==2:v=z.ZeroExt(16,z.Extract(15,0,v))
        dst(z.Extract(15,0,v) if a[0].size==2 else v)
    elif m=='xchg':
        x,y=read(a[0]),read(a[1]);put(regs,ins.reg_name(a[0].reg),y);put(regs,ins.reg_name(a[1].reg),x)
    elif m in ['add','sub','cmp','neg','inc','dec']:
        x=read(a[0]);y=read(a[1],x.size()) if len(a)>1 else z.BitVecVal(1,x.size());old_cf=flags['CF']
        if m=='neg':y=x;x=z.BitVecVal(0,x.size())
        subtract=m in ['sub','cmp','neg','dec'];v=x-y if subtract else x+y;arith(x,y,v,subtract)
        if m in ['inc','dec']:flags['CF']=old_cf
        if m!='cmp':dst(v)
    elif m in ['and','or','xor','test']:
        x=read(a[0]);y=read(a[1],x.size());v=x&y if m in ['and','test'] else x|y if m=='or' else x^y
        flags.update(CF=z.BoolVal(False),OF=z.BoolVal(False),AF=undef('AF'),ZF=v==0,SF=z.Extract(v.size()-1,v.size()-1,v)==1,PF=parity(v))
        if m!='test':dst(v)
    elif m=='not':dst(~read(a[0]))
    elif m in ['shl','sal','shr','sar']:
        assert a[1].type==cs.x86.X86_OP_IMM;x=read(a[0]);n=a[1].imm&31;w=x.size()
        if not n:return regs,flags
        if n>=w:raise ValueError('Large shift undefined carry')
        v=x<<n if m in ['shl','sal'] else z.LShR(x,n) if m=='shr' else x>>n;dst(v);carry=z.Extract(w-n,w-n,x)==1 if m in ['shl','sal'] else z.Extract(n-1,n-1,x)==1
        flags.update(CF=carry,AF=undef('AF'),OF=(z.Xor(z.Extract(w-1,w-1,v)==1,carry) if m in ['shl','sal'] else z.Extract(w-1,w-1,x)==1 if m=='shr' else z.BoolVal(False)) if n==1 else undef('OF'),ZF=v==0,SF=z.Extract(w-1,w-1,v)==1,PF=parity(v))
    elif m.startswith('set'):
        dst(z.If(condition(m[3:],flags),z.BitVecVal(1,8),z.BitVecVal(0,8)))
    elif m=='lahf':
        v=z.BitVecVal(2,8)
        for flag,bit in [('CF',0),('PF',2),('AF',4),('ZF',6),('SF',7)]:v|=z.If(flags[flag],z.BitVecVal(1<<bit,8),z.BitVecVal(0,8))
        put(regs,'ah',v)
    elif m=='sahf':
        v=get(regs,'ah')
        for flag,bit in [('CF',0),('PF',2),('AF',4),('ZF',6),('SF',7)]:flags[flag]=z.Extract(bit,bit,v)==1
    elif m=='clc':flags['CF']=z.BoolVal(False)
    elif m=='stc':flags['CF']=z.BoolVal(True)
    elif m=='cmc':flags['CF']=z.Not(flags['CF'])
    elif m=='nop':pass
    else:raise ValueError('Unsupported '+m)
    return {k:z.simplify(v) for k,v in regs.items()},{k:z.simplify(v) for k,v in flags.items()}

def analyze(reader,start,variant,max_steps=24,max_states=64):
    regs={r:z.BitVec('entry_'+r,32) for r in GPRS};regs['eax']=z.BitVec('exchanged_memory',32);other=dict(regs)
    f={n:z.BoolVal(n in ['PF','ZF']) for n in FLAGS};g=dict(f)
    if variant==4:g={n:z.Bool('pre_window_'+n) for n in FLAGS}
    elif variant==5:other['edx']=z.BitVec('pre_window_eax',32)
    else:assert variant==6
    queue=[(start,regs,other,f,g,z.BoolVal(True),[])];closed=[];blocked=[];queries=[];count=0
    def check(domain,predicate,kind,pc):
        solver=z.Solver();solver.set(timeout=100);solver.add(domain,predicate);status=str(solver.check());raw=solver.to_smt2();queries.append(dict(kind=kind,pc=pc,status=status,SMT2=raw,SHA256=hashlib.sha256(raw.encode()).hexdigest(),witness=str(solver.model()) if status=='sat' else None));return status
    while queue and count<max_states:
        pc,a,b,fa,fb,domain,trace=queue.pop();count+=1
        delta=z.Or(*[a[r]!=b[r] for r in GPRS],*[fa[n]!=fb[n] for n in FLAGS])
        status=check(domain,delta,'state_difference',pc)
        if status=='unsat':closed.append(dict(pc=pc,trace=trace));continue
        if status=='unknown':blocked.append(dict(pc=pc,reason='SMT_UNKNOWN'));continue
        if len(trace)>=max_steps:blocked.append(dict(pc=pc,reason='STEP_BUDGET'));continue
        i=next(md.disasm(reader(pc,15),pc,count=1),None)
        if i is None:blocked.append(dict(pc=pc,reason='UNDECODABLE'));continue
        trace=trace+[dict(RVA=pc,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str)]
        if i.mnemonic!='lea' and (any(o.type==cs.x86.X86_OP_MEM for o in i.operands) or i.mnemonic in ['push','pop','pushfd','popfd','pushal','popal','enter','leave','call','ret','retf','iret','iretd']):
            blocked.append(dict(pc=pc,reason='DIFFERENT_STATE_AT_MEMORY_OR_ABI_OBSERVER',trace=trace));continue
        if i.group(cs.CS_GRP_JUMP):
            if not i.operands or i.operands[0].type!=cs.x86.X86_OP_IMM:blocked.append(dict(pc=pc,reason='INDIRECT_CONTROL'));continue
            target=i.operands[0].imm
            if i.mnemonic=='jmp':queue.append((target,a,b,fa,fb,domain,trace));continue
            try:ca,cb=condition(i.mnemonic,fa),condition(i.mnemonic,fb)
            except ValueError as e:blocked.append(dict(pc=pc,reason=str(e)));continue
            if check(domain,ca!=cb,'branch_difference',pc)!='unsat':blocked.append(dict(pc=pc,reason='CONDITIONAL_PATH_DIVERGENCE',trace=trace));continue
            for dest,predicate in [(target,ca),(pc+i.size,z.Not(ca))]:
                reach=check(domain,predicate,'path_reachable',pc)
                if reach=='sat':queue.append((dest,dict(a),dict(b),dict(fa),dict(fb),z.And(domain,predicate),trace))
                elif reach=='unknown':blocked.append(dict(pc=pc,reason='UNKNOWN_PATH'))
            continue
        try:aa,ffa=step(i,a,fa,'original');bb,ffb=step(i,b,fb,'candidate')
        except (ValueError,AssertionError,KeyError) as e:blocked.append(dict(pc=pc,reason=str(e),trace=trace));continue
        queue.append((pc+i.size,aa,bb,ffa,ffb,domain,trace))
    if queue:blocked.append(dict(reason='STATE_BUDGET',pending=len(queue)))
    return dict(variant_bytes=variant,all_explored_paths_converged=bool(closed) and not blocked,convergence=closed,blockers=blocked,states=count,queries=queries,source_entry_closure=False,replacement_memory_fault_contract=False,instruction_fetch_fault_contract=False,integration_approved=False)

def main():
    pe=dependency('pefile').PE(str(O/'kernel-source.exe'));raw=(O/'kernel-source.exe').read_bytes();prior=json.loads((R/'reports/performance-v58/atomics/native-XCHG/comparison.json').read_text());assert hashlib.sha256(raw).hexdigest()==prior['source_SHA256']
    rows=[]
    for site in prior['sites']:
        for variant in [4,5,6]:
            row=analyze(pe.get_data,site['site_RVA']+5,variant);row.update(site_RVA=site['site_RVA'],helper_RVA=site['helper_RVA'],prior_four_byte_candidate=any(c['size']==4 for c in site['candidates']));rows.append(row)
    out=OUT/'atomics';out.mkdir(exist_ok=True);summary={str(v):dict(total=sum(r['variant_bytes']==v for r in rows),post_window_convergence=sum(r['variant_bytes']==v and r['all_explored_paths_converged'] for r in rows)) for v in [4,5,6]}
    report=dict(status='DUAL_SSA_CONTEXT_REFINEMENT_NOT_INTEGRATION',kernel_SHA256=prior['source_SHA256'],summary=summary,rows=rows,undefined_flags='Independent nondeterministic values, not presumed equal',conditional_paths=True,derived_register_values=True,partial_registers=True,source_entries_all_proved=False,certified_bytes=0)
    (out/'context-SSA.json').write_text(json.dumps(report,indent=2));print(json.dumps(summary),flush=True)

if __name__=='__main__':main()
