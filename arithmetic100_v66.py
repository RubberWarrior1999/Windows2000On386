"""Exact24 Server NTDLL: modular IMUL20/LEA5+75 and a useful LEA copy.

The only DIV in the changed window is abstracted compositionally AFTER its
complete operand equality and no-#DE domain have separate checked proofs.
No old certificate or offset from another OS is imported.
"""
import struct,time
from v66_common import *
import arithmetic365_v66 as B
import flag_grammar as G
import direct_386_backend as D
SOURCE=R.parent/'server2003-encodings-v14/candidate-386/ntdll.dll'
SOURCE_SHA='bc1e751dbaa0dbf970660a676bb85dcfed474532dd070eb98510991806123214'
RVA=0x2ab49;FUNCTION=0x2ab1d;END=0x2ab92
OLD=bytes.fromhex('8bc16bc06483c04bf7f733d28bf869c05471ffff03c88bc1')
NEW=bytes.fromhex('6bc1148d44804bf7f733d28bf869c05471ffff03c88d4100')
DIVISOR=0x37bb49

def decoded(raw,at=RVA):
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;rows=list(md.disasm(raw,at));assert sum(i.size for i in rows)==len(raw)
    return cs,rows

decode=decoded

def imul(state,ins,label,z):
    dst,src,imm=ins.operands;x=G.lane(state,ins.reg_name(src.reg),z);y=z.BitVecVal(imm.imm,32);wide=z.SignExt(32,x)*z.SignExt(32,y);low=z.Extract(31,0,wide);overflow=wide!=z.SignExt(32,low)
    state=G.clone(state);G.write(state,ins.reg_name(dst.reg),low,z);state['flags'].update(CF=overflow,OF=overflow)
    for f in ('SF','ZF','AF','PF'):state['flags'][f]=z.Bool(f'undefined_{f}_{label}_{ins.address}');state['undefined'].add(f)
    return state

def symbolic(raw,label,z,at=RVA):
    cs,rows=decoded(raw,at);state=G.initial(z);divisions=[]
    Q=z.Function('same_DIV_quotient',*[z.BitVecSort(32)]*4);Remainder=z.Function('same_DIV_remainder',*[z.BitVecSort(32)]*4)
    for ins in rows:
        if ins.mnemonic=='imul':state=imul(state,ins,label,z)
        elif ins.mnemonic=='div':
            x=state['regs']['eax'];y=state['regs']['edx'];d=G.lane(state,ins.reg_name(ins.operands[0].reg),z);divisions.append(dict(EAX=x,EDX=y,divisor=d,PC=ins.address));state=G.clone(state);state['regs']['eax']=Q(x,y,d);state['regs']['edx']=Remainder(x,y,d)
            for f in G.FLAGS:state['flags'][f]=z.Bool(f'undefined_DIV_{f}_{label}_{ins.address}');state['undefined'].add(f)
        else:state=G.step(state,ins,z,cs,tag=label+'_'+str(ins.address))
        state['regs']={r:z.simplify(v,som=True) for r,v in state['regs'].items()}
    return state,divisions

def query(name,condition,z,expect):
    solver=z.Solver();solver.set(timeout=60000);solver.add(condition);text=solver.to_smt2();digest=hashlib.sha256(text.encode()).hexdigest();p=O/'arithmetic/100-SMT'/f'{digest}.smt2';p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding='utf-8');t=time.perf_counter();status=str(solver.check());row=dict(name=name,status=status,query=str(p),sha256=digest,seconds=time.perf_counter()-t,counterexample=str(solver.model()) if status=='sat' else None);assert status==expect,row;return row

def main():
    storage();assert sha(SOURCE)==SOURCE_SHA;pe=D.pefile.PE(str(SOURCE));assert pe.get_data(RVA,len(OLD))==OLD and len(OLD)==len(NEW)==24
    cs,fn=decoded(pe.get_data(FUNCTION,END-FUNCTION),FUNCTION)
    assert all(not i.group(cs.CS_GRP_JUMP) and not i.group(cs.CS_GRP_CALL) for i in fn)
    assert pe.get_data(0x2ab32,2)==bytes.fromhex('33d2') and pe.get_data(0x2ab35,5)==bytes.fromhex('bf49bb3700')
    prefix=[i for i in fn if 0x2ab32<i.address<RVA]
    assert all(not any(o.type==cs.x86.X86_OP_REG and i.reg_name(o.reg)=='edx' and o.access&cs.CS_AC_WRITE for o in i.operands) for i in prefix)
    assert all(not any(o.type==cs.x86.X86_OP_REG and i.reg_name(o.reg)=='edi' and o.access&cs.CS_AC_WRITE for o in i.operands) for i in prefix if i.address!=0x2ab35)
    z=dependency('z3');a,ad=symbolic(OLD,'original',z);b,bd=symbolic(NEW,'alternative',z);assert len(ad)==len(bd)==1
    before_a,_=symbolic(OLD[:8],'original_prefix',z);before_b,_=symbolic(NEW[:7],'alternative_prefix',z)
    proofs=[query('non-vacuous-domain',z.And(G.initial(z)['regs']['edx']==0,G.initial(z)['regs']['edi']==DIVISOR),z,'sat')]
    proofs.append(query('complete-GPR-before-DIV',z.Or(*[before_a['regs'][r]!=before_b['regs'][r] for r in G.REGS]),z,'unsat'))
    proofs.append(query('DIV-operand-congruence',z.Or(*[ad[0][r]!=bd[0][r] for r in ('EAX','EDX','divisor')]),z,'unsat'))
    proofs.append(query('DIV-no-zero-and-no-overflow',z.And(G.initial(z)['regs']['edx']==0,G.initial(z)['regs']['edi']==DIVISOR,z.Or(ad[0]['divisor']==0,z.UGE(z.Concat(ad[0]['EDX'],ad[0]['EAX']),z.ZeroExt(32,ad[0]['divisor'])<<32))),z,'unsat'))
    proofs.append(query('compositional-all-GPR-final-flags',G.different(a,b,z),z,'unsat'))
    bad=bytes.fromhex(NEW.hex().replace('6bc114','6bc113',1));badstate,_=symbolic(bad,'wrong_multiplier',z)
    proofs.append(query('negative-control-wrong-multiplier',G.different(a,badstate,z),z,'sat'))
    proofs.append(query('outside-domain-DIV-can-fault',z.And(G.initial(z)['regs']['edx']==DIVISOR,G.initial(z)['regs']['edi']==DIVISOR),z,'sat'))
    listing=lambda raw:[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in decoded(raw)[1]]
    save('arithmetic/100-exact24.json',dict(source=str(SOURCE),source_sha256=SOURCE_SHA,RVA=RVA,file_offset=pe.get_offset_from_rva(RVA),old=OLD.hex(),new=NEW.hex(),old_listing=listing(OLD),new_listing=listing(NEW),bytes=24,bytes_recovered=0,function_start=FUNCTION,function_end=END,source_prefix_dominates=True,source_prefix_scope='Only entry at function2AB1D: linear CFG, XOR EDX at2AB32 and MOV EDI,3652425 at2AB35 precede window; separate ingress audit required',proofs=proofs,compositional_DIV_contract='Identical complete operands proved; deterministic quotient/remainder abstracted with the same uninterpreted functions. The abstraction over-approximates all successful DIV results; actual real-entry no-DE domain proved separately. Independent undefined flags are killed by ADD before window exit.',all_exit_flags_defined=not a['undefined'] and not b['undefined'],memory_operations_added=0,memory_operations_moved=0,instruction_count=[len(decoded(OLD)[1]),len(decoded(NEW)[1])],imports=[x.dll.decode() for x in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])],DLL_entrypoint=pe.OPTIONAL_HEADER.AddressOfEntryPoint,integration_admitted=False,open=['All legitimate ingress and code readers','Exact source public API call tree','Fresh whole-window PIT','Actual Windows loader/API/fault/lifecycle validation']))
    print('Exact24:',len(decoded(OLD)[1]),'->',len(decoded(NEW)[1]),'instructions; full-state composition UNSAT, DIV domain proved',flush=True)

if __name__=='__main__':main()
