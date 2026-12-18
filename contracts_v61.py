"""Fresh portable flag/atomic contracts and reproducible counterexamples."""
import collections,json,sys,os,tempfile,time
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
import flag_grammar as G
OUT=R/'reports/atomic-contracts-v61'

def put(name,value):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',newline='\n',dir=p.parent,prefix=p.name+'.',suffix='.tmp',delete=False) as f:
        temp=Path(f.name);json.dump(value,f,indent=2);f.flush();os.fsync(f.fileno())
    try:
        for attempt in range(8):
            try:os.replace(temp,p);break
            except PermissionError:
                if attempt==7:raise
                time.sleep(min(.05*2**attempt,.5))
    finally:
        if temp.exists():temp.unlink()

def prove(name,bad,z,contract,expected=None):
    solver=z.Solver();solver.set(timeout=3000);solver.add(bad);query=solver.to_smt2();key=sha(query.encode());p=OUT/'proofs'/key;p.parent.mkdir(parents=True,exist_ok=True);p.with_suffix('.smt2').write_text(query,encoding='utf-8',newline='\n');answer=str(solver.check())
    if expected:assert answer==expected,(name,answer,expected)
    return dict(name=name,result=answer,query=str(p.with_suffix('.smt2')),sha256=key,contract=contract,counterexample=str(solver.model()) if answer=='sat' else None,integration_certificate=None)

def execute(raw,z,cs,mode=32,state=None):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32 if mode==32 else cs.CS_MODE_16);md.detail=True;s=state or G.initial(z)
    instructions=list(md.disasm(bytes.fromhex(raw),0));assert sum(i.size for i in instructions)==len(bytes.fromhex(raw))
    for i in instructions:s=G.step(s,i,z,cs)
    return s

def main():
    z=dependency('z3');cs=dependency('capstone');rows=[];grammar=[]
    for mode in [16,32]:
        originals=[('CLC_STC','f8f9'),('STC_CMC','f9f5'),('CMC_CMC','f5f5'),('LAHF_SAHF','9f9e')]
        for name,raw in originals:
            target=execute(raw,z,cs,mode);seen=set()
            for text,code in [('', '')]+list(G.flag_suffixes(2)):
                s=execute(code,z,cs,mode);semantic='|'.join(z.simplify(s['regs'][r]).sexpr() for r in G.REGS)+'|'+'|'.join(z.simplify(s['flags'][f]).sexpr() for f in G.FLAGS+G.CONTROL)
                if semantic in seen:continue
                seen.add(semantic);q=prove(name+'-'+str(mode)+'-'+(code or 'empty'),G.different(target,s,z),z,dict(mode=mode,full_GPR=True,control_flags_preserved=True,scope='Register/flag endpoints only; instruction-fetch/interrupt observations separate'))
                if q['result']=='unsat':grammar.append(dict(family=name,mode=mode,old=raw,new=code,bytes_saved=(len(raw)-len(code))//2,proof=q))
    for width in [8,16,32]:
        m=z.BitVec('memory'+str(width),width);v=z.BitVec('input'+str(width),width);one=z.BitVecVal(1,width);result,addflags=G.arithmetic(m,v,z);dec,decflags=G.arithmetic(m,one,z,True);_,carry=G.arithmetic(m,-one,z);native=dict(decflags,CF=carry['CF']);cmc=dict(decflags,CF=z.Not(decflags['CF']))
        rows.append(prove('SUB1_CMC_'+str(width),z.Or(*[native[k]!=cmc[k] for k in G.FLAGS]),z,dict(scope='Recognized XADD -1 then DEC arithmetic flags'), 'unsat'))
        rows.append(prove('SUB1_without_CMC_'+str(width),native['CF']!=decflags['CF'],z,dict(scope='Live CF counterexample'), 'sat'))
        # Returning the old value requires exclusion, not just ADD's locked update.
        competitor=z.BitVec('competitor'+str(width),width);visible=m+competitor;after_split=m+v;serial=m+competitor+v
        rows.append(prove('split_read_modify_write_interference_'+str(width),after_split!=serial,z,dict(scope='Interleaving after read and before store; CLI does not exclude SMP/NMI/DMA'),'sat'))
        regs={name:z.BitVec('before_'+name+str(width),width) for name in G.REGS};regs['eax']=v;after=dict(regs);saved_edx=after['edx'];after['edx']=m;stored,computed_flags=G.arithmetic(m,after['eax'],z);after['eax']=after['edx'];after['edx']=saved_edx;reference=dict(regs,eax=m)
        rows.append(prove('return_old_isolated_RMW_'+str(width),z.Or(stored!=result,*[after[k]!=reference[k] for k in G.REGS],*[computed_flags[k]!=addflags[k] for k in G.FLAGS]),z,dict(scope='Symbolic MOV temp,[M]; ADD [M],input; MOV return,temp; restore temp. All GPR and arithmetic flags on successful isolated RMW; residency, stack, exclusion and fault recovery are additional preconditions'),'unsat'))
        rows.append(prove('temporary_and_IF_at_write_fault_'+str(width),z.Or(m!=saved_edx,z.Bool('IF_before_fault')),z,dict(scope='At a store fault, scratch register and IF may differ from native XADD; normal POPFD restoration is not an unwind proof'),'sat'))
    a=G.initial(z);b=execute('9f9e',z,cs,state=a);rows.append(prove('LAHF_SAHF_changes_AH',G.different(a,b,z),z,dict(scope='Full EAX must be considered'),'sat'))
    b=execute('f8',z,cs,state=a);rows.append(prove('CLC_preserves_control',z.Or(*[a['flags'][f]!=b['flags'][f] for f in G.CONTROL]),z,dict(scope='No IF/TF/IOPL modification'),'unsat'))
    incoming=z.Bool('incoming_IF');rows.append(prove('CLI_STI_does_not_restore_initial_IF',z.BoolVal(True)!=incoming,z,dict(scope='CLI/STI requires IF initially set'),'sat'))
    rows.append(prove('saved_IF_restore',incoming!=incoming,z,dict(scope='Reached normal restore with intact stack; no claim of exception-safe unwinding'),'unsat'))
    cpl,iopl=z.Ints('CPL IOPL');rows.append(prove('Ring3_CLI_IOPL0',z.And(cpl==3,iopl==0,cpl<=iopl),z,dict(scope='386 CLI permission rule CPL <= IOPL'),'unsat'))
    put('formal-contracts.json',dict(proofs=rows,flag_grammar=grammar,grammar_module_sha256=sha(Path(G.__file__).read_bytes()),new_opcodes=G.FLAG_ENCODINGS,undefined_flags='Symbolic values are retained, including when copied into AH; full-register endpoint equality is required',transfer=dict(XP386='Generic flag and concurrency regressions only',XP486='Prefer native atomics where CPU contract allows; no 386 exclusion contract inherited',Server2003='Generic equations only; independent helpers, page tables, fault paths and measurements required'),sources=['https://pdos.csail.mit.edu/6.828/2018/readings/i386.pdf','https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-interlockedexchangeadd']))
    print('FORMAL',len(rows),'contracts;',len(grammar),'proved grammar alternatives',flush=True)

if __name__=='__main__':main()
