"""A single exact-length Server2003 window; no production binary writes."""
import copy,struct,time
from v66_common import *
import direct_386_backend as D
from dxt_timing_v64 import asm
import flag_grammar as G
SOURCE=R.parent/'server2003-encodings-v14/candidate-386/msvcrt.dll'
SOURCE_SHA='ad24fab3d46b2d3b0e15a08a5ca9ebed90c9def4649de5b91d60d882ede6e00e'
RVA=0x3c108
OLD=bytes.fromhex('8bc669c06d01000003cf03cb03c1')
# Retain MOV and the three original ADD addresses. No NOP or padding.
NEW=bytes.fromhex('8bc66bc0498d048003cf03cb03c1')

def decode(raw):
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    rows=list(md.disasm(raw,RVA));assert sum(x.size for x in rows)==len(raw)
    return cs,rows

def symbolic(raw,label,z):
    cs,rows=decode(raw);state=G.initial(z)
    for ins in rows:
        if ins.mnemonic!='imul':state=G.step(state,ins,z,cs,tag=label+'_'+str(ins.address));continue
        assert len(ins.operands)==3 and all(o.type in (cs.x86.X86_OP_REG,cs.x86.X86_OP_IMM) for o in ins.operands)
        dst,src,imm=ins.operands;w=dst.size*8;assert w==32
        x=G.lane(state,ins.reg_name(src.reg),z);y=z.BitVecVal(imm.imm,w)
        wide=z.SignExt(w,x)*z.SignExt(w,y);low=z.Extract(w-1,0,wide);overflow=wide!=z.SignExt(w,low)
        G.write(state,ins.reg_name(dst.reg),low,z);state['flags'].update(CF=overflow,OF=overflow)
        for name in ('SF','ZF','AF','PF'):state['flags'][name]=z.Bool('undefined_'+name+'_'+label+'_'+str(ins.address));state['undefined'].add(name)
    return state

def query(name,condition,z,expected):
    solver=z.Solver();solver.set(timeout=60000);solver.add(condition);text=solver.to_smt2();digest=hashlib.sha256(text.encode()).hexdigest();path=O/'arithmetic/SMT'/f'{digest}.smt2';path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text,encoding='utf-8');started=time.perf_counter();status=str(solver.check());elapsed=time.perf_counter()-started
    row=dict(name=name,status=status,query=str(path),sha256=digest,seconds=elapsed,counterexample=str(solver.model()) if status=='sat' else None)
    assert status==expected,row
    return row

def main():
    storage();assert sha(SOURCE)==SOURCE_SHA;pe=D.pefile.PE(str(SOURCE));assert pe.get_data(RVA,len(OLD))==OLD and len(OLD)==len(NEW)==14
    z=dependency('z3');before=symbolic(OLD,'old',z);after=symbolic(NEW,'new',z)
    proofs=[query('non-vacuous-domain',z.BoolVal(True),z,'sat'),query('all-complete-GPR-and-final-flags',G.different(before,after,z),z,'unsat')]
    # Preserve the diagnostic regression: IMUL flags alone are different.
    a=symbolic(OLD[:8],'partial-old',z);b=symbolic(NEW[:8],'partial-new',z)
    proofs.append(query('intermediate-IMUL-flags-may-differ',z.Or(*[a['flags'][f]!=b['flags'][f] for f in ('CF','OF')]),z,'sat'))
    reloc_fields=[e.rva for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type and e.rva<RVA+14 and e.rva+4>RVA]
    section=pe.get_section_by_rva(RVA);assert section.Characteristics&0x20000000
    def listing(raw):return [dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in decode(raw)[1]]
    row=dict(source=str(SOURCE),source_sha256=SOURCE_SHA,RVA=RVA,file_offset=pe.get_offset_from_rva(RVA),old=OLD.hex(),new=NEW.hex(),old_listing=listing(OLD),new_listing=listing(NEW),bytes=14,bytes_recovered=0,proofs=proofs,undefined_exit_flags=sorted(after['undefined']),relocations_overlapping=reloc_fields,domain='All 8 complete GPR, arbitrary input flags; signed IMUL low32; no range/high-bit assumption',changed_intermediate_boundaries=[RVA+5],unchanged_original_suffix_addresses=[RVA+8,RVA+10,RVA+12],memory_operations_added=0,stack_operations_added=0,privileged_operations_added=0,source_mode='USE32',integration_admitted=False,open=['Function ingress and code observers','Source-specific calling path','Measured whole-window gain','Loaded source identity, exceptions and real component validation'])
    save('arithmetic/365-exact14.json',row);decision('arithmetic','partial',['arithmetic/365-exact14.json'],row['open'],next_action='Close source function/public API ingress and measure this exact encoding')
    print('Exact14 full-GPR/final-flags proof UNSAT; intermediate CF/OF SAT; no integration',flush=True)

if __name__=='__main__':main()
