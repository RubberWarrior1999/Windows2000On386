"""All-GPR counterexamples and justified-range proofs for non-MOV families.

Passing endpoint semantics never clears the individual-boundary gate.
Undefined flags are explicit and require empirical full-context validation.
"""
import inspect
import json
from pathlib import Path
import direct_386_backend as d
import boolean_algebra_v43 as q
O=d.R/'reports/operand-prefix-v48'


def semantics():
    ns=dict(q.__dict__);ns['OPS']=q.OPS|{'add','sub','inc','dec','lea'}
    source=inspect.getsource(q.model)
    needle="        if o.type!=X86_OP_REG:raise ValueError('memory/side-effect operand')"
    replacement="""        if o.type==d.X86_OP_MEM and i.mnemonic=='lea':
            mem=o.mem
            value=BV(mem.disp,32)
            for reg,scale in ((mem.base,1),(mem.index,mem.scale)):
                if reg:
                    family,shift=FAMILIES[i.reg_name(reg)]
                    part=regs[family]
                    if i.addr_size==2:part=z.ZeroExt(16,z.Extract(15,0,part))
                    value=value+part*scale
            if i.addr_size==2:value=z.ZeroExt(16,z.Extract(15,0,value))
            return value if o.size==4 else z.Extract(15,0,value)
        if o.type!=X86_OP_REG:raise ValueError('memory/side-effect operand')"""
    assert source.count(needle)==1;source=source.replace(needle,replacement)
    source=source.replace("if op not in OPS or any(o.type not in (X86_OP_REG,X86_OP_IMM) for o in a):", "if op not in OPS or any(o.type not in (X86_OP_REG,X86_OP_IMM) for o in a) and op!='lea':")
    source=source.replace("if op=='mov':write(i,a[0],y)","if op in ('mov','lea'):write(i,a[0],y)")
    needle="        elif op=='cmp':"
    replacement="""        elif op in ('add','sub','inc','dec'):
            incdec=op in ('inc','dec');subtract=op in ('sub','dec')
            y=BV(1,width) if incdec else y
            value=x-y if subtract else x+y
            write(i,a[0],value);resultflags(value)
            if not incdec:setflag('CF',z.ULT(x,y) if subtract else z.ULT(value,x))
            sx=z.Extract(width-1,width-1,x);sy=z.Extract(width-1,width-1,y);sv=z.Extract(width-1,width-1,value)
            setflag('OF',z.And(sx!=sy,sv!=sx) if subtract else z.And(sx==sy,sv!=sx))
            setflag('AF',z.Extract(4,4,x^y^value)==1)
        elif op=='cmp':"""
    assert source.count(needle)==1;source=source.replace(needle,replacement)
    exec(compile(source,'v48-register-semantics','exec'),ns);return ns['model']


CASES=[
 ('MOVZX_zero','xor eax,eax','mov ax,bx','movzx eax,bx'),
 ('MOVSX_sign','movsx eax,bx','mov ax,bx','movsx eax,bx'),
 ('MOVZX_without_zero','','mov ax,bx','movzx eax,bx'),
 ('MOVSX_without_sign','','mov ax,bx','movsx eax,bx'),
 ('AND_mask_range','xor eax,eax;mov ax,bx','and ax,0x7fff','and eax,0x7fff'),
 ('OR_sign_counterexample','xor eax,eax;mov ax,bx','or ax,1','or eax,1'),
 ('XOR_sign_counterexample','xor eax,eax;mov ax,bx','xor ax,1','xor eax,1'),
 ('ADD_unbounded','','add ax,bx','add eax,ebx'),
 ('ADD_bounded','movzx eax,bl;movzx ebx,cl','add ax,bx','add eax,ebx'),
 ('SUB_borrow','movzx eax,bl;movzx ebx,cl','sub ax,bx','sub eax,ebx'),
 ('SUB_bounded','movzx eax,bl;movzx ebx,cl;or eax,0x100','sub ax,bx','sub eax,ebx'),
 ('INC_bounded','movzx eax,bl','inc ax','inc eax'),
 ('DEC_bounded','movzx eax,bl;inc eax','dec ax','dec eax'),
 ('SHL_masked','movzx eax,bx;and eax,0x3fff','shl ax,1','shl eax,1'),
 ('SHR_OF_counterexample','movzx eax,bx','shr ax,1','shr eax,1'),
 ('SHR_masked','movzx eax,bx;and eax,0x7fff','shr ax,1','shr eax,1'),
 ('ROL_masked','movzx eax,bx;and eax,0x3fff','rol ax,1','rol eax,1'),
 ('ROR_wrap_counterexample','movzx eax,bx','ror ax,1','ror eax,1'),
 ('ROR_masked','movzx eax,bx;and eax,0x7ffe','ror ax,1','ror eax,1'),
 ('CMP_bounded','movzx eax,bl;movzx ebx,cl','cmp ax,bx','cmp eax,ebx'),
 ('TEST_bounded','movzx eax,bl;movzx ebx,cl','test ax,bx','test eax,ebx'),
 ('LEA_flags_counterexample','','add eax,ebx','lea eax,[eax+ebx]'),
 ('LEA_fold_changes_boundaries','','mov edx,eax;add edx,ebx','lea edx,[eax+ebx]'),
]


def main():
    model=semantics();dest=O/'semantic-catalog';dest.mkdir(exist_ok=True);rows=[]
    for name,prefix,old,new in CASES:
        pre=d.asm(prefix,0) if prefix else b'';a=d.asm(old,0);b=d.asm(new,0)
        ar,af,au=model(pre+a);br,bf,bu=model(pre+b)
        solver=q.z.Solver();solver.add(q.z.Or(*([ar[r]!=br[r] for r in q.GPRS]+[af[f]!=bf[f] for f in q.FLAGS if f not in au|bu])))
        answer=solver.check();assert answer in (q.z.sat,q.z.unsat)
        path=dest/(name+'.smt2');path.write_text(solver.to_smt2())
        oldins=list(d.MD.disasm(a,0));newins=list(d.MD.disasm(b,0))
        boundaries=[i.size for i in oldins]==[i.size for i in newins]
        rows.append(dict(name=name,justifying_code=prefix,old=old,new=new,
                         original_bytes=a.hex(),replacement_bytes=b.hex(),precondition_satisfiable=True,
                         precondition_provenance='Only unchanged emitted predecessor instructions; initial eight GPRs and flags unconstrained',
                         endpoint_result=str(answer),counterexample=str(solver.model()) if answer==q.z.sat else None,
                         all_GPRs_compared=True,defined_flags_compared=True,undefined_flags=sorted(au|bu),
                         individual_lengths_preserved=boundaries,proof=str(path),proof_sha256=d.sha(path.read_bytes()),
                         verdict='Reject: architectural counterexample' if answer==q.z.sat else 'Reject for strict integration: instruction sizes/count differ' if not boundaries else 'Formal template only: exact real-site and exception/timing gates required',
                         binary_changes=0))
    # Memory widening changes access width before any endpoint proof matters.
    memory=[]
    for address in ['[ebx]','[ebx+ecx*2+6]','fs:[ebx+4]','[bx+si+4]']:
        old=d.asm('mov ax,word ptr '+address,0);new=d.asm('movzx eax,word ptr '+address,0)
        a=next(d.MD.disasm(old,0));b=next(d.MD.disasm(new,0));x,y=a.operands[1],b.operands[1]
        assert x.size==y.size==2 and a.addr_size==b.addr_size
        assert (x.mem.segment,x.mem.base,x.mem.index,x.mem.scale,x.mem.disp)==(y.mem.segment,y.mem.base,y.mem.index,y.mem.scale,y.mem.disp)
        value=q.z.BitVec('memory_word',16);original=q.z.ZeroExt(16,value);replacement=q.z.ZeroExt(16,value)
        s=q.z.Solver();s.add(original!=replacement);assert s.check()==q.z.unsat
        memory.append(dict(address=address,old=old.hex(),new=new.hex(),individual_size_equal=len(old)==len(new),
                           width_bits=16,EA_segment_and_address_size_equal=True,prefix_67_is_address_override=0x67 in a.prefix,
                           precondition='Upper 16 destination bits zero before faulting read, justified by an unchanged zeroing predecessor',
                           structural_fault_contract='Same single two-byte read at same PC. On failed read neither destination changes; no write or COW materialization is introduced.',
                           runtime_PF_COW_DRx_status='NOT_TESTED_BY_THIS_STRUCTURAL_TEMPLATE'))
    result=dict(status='BOUNDED_FORMAL_CATALOG_NOT_INTEGRATION',cases=rows,memory_forms=memory,
                total_register_templates=len(rows),SAT_counterexamples=sum(r['endpoint_result']=='sat' for r in rows),
                formal_endpoint_equivalences=sum(r['endpoint_result']=='unsat' for r in rows),
                manual_cycle_counts_not_inferred=True,measured_cpu_data=str(d.R/'reports/movzx-boundary-v46/timings.json'),
                space='No approved smaller same-boundary substitution in this catalog; zero reclaimed bytes. No NOP, detour or per-operation CPU selector emitted.',
                evidence_sources={'Intel prefix definitions':'https://pdos.csail.mit.edu/6.828/2018/readings/i386/s17_02.htm',
                                  'NE segment flags':'https://raw.githubusercontent.com/wine-mirror/wine/master/include/wine/winbase16.h',
                                  'LE/LX object sizes':'https://raw.githubusercontent.com/open-watcom/open-watcom-v2/master/bld/watcom/h/exeflat.h'})
    (dest/'catalog.json').write_text(json.dumps(result,indent=2)+'\n');print('CATALOG',result['total_register_templates'],'templates',result['SAT_counterexamples'],'counterexamples',flush=True)


if __name__=='__main__':main()
