"""Explicit memory forms: offset, segment, width and destination proof obligations.

This model proves identity of requested memory transactions, not a replacement
implementation of x86 paging or an OS permission/copy-on-write proof.
"""
import json
import direct_386_backend as d
import boolean_algebra_v43 as q
z=q.z;O=d.R/'reports/lea32-address-v51/memory'
def main():
    O.mkdir(exist_ok=True);rows=[]
    regs={r:z.BitVec(r,32) for r in q.GPRS};memory=z.Array('data',z.BitVecSort(32),z.BitVecSort(8))
    bx=regs['ebx'];si=regs['esi'];oldEA=z.ZeroExt(16,z.Extract(15,0,bx+si));newEA=bx+si
    segment=z.BitVec('DS_base',32);oldLinear=segment+oldEA;newLinear=segment+newEA
    good=oldEA==newEA
    for name,old,new,width,extend in [('MOV32','678b00','8b0433',32,'none'),('MOV16','66678b00','668b0433',16,'partial'),
        ('MOVZX16','670fb700','0fb70433',16,'zero'),('MOVSX16','670fbf00','0fbf0433',16,'sign')]:
        assert len(bytes.fromhex(old))==len(bytes.fromhex(new))
        def result(address):
            value=z.Concat(*[z.Select(memory,address+q.BV(i,32)) for i in reversed(range(width//8))])
            return z.Concat(z.Extract(31,16,regs['eax']),value) if extend=='partial' else z.ZeroExt(16,value) if extend=='zero' else z.SignExt(16,value) if extend=='sign' else value
        oldRegs=dict(regs,eax=result(oldLinear));newRegs=dict(regs,eax=result(newLinear))
        # Rights/fault machinery receives identical byte addresses and widths.
        requests=z.Or(*[oldLinear+q.BV(i,32)!=newLinear+q.BV(i,32) for i in range(width//8)])
        solver=z.Solver();solver.add(good,z.Or(requests,*[oldRegs[r]!=newRegs[r] for r in q.GPRS]));assert solver.check()==z.unsat
        path=O/(name+'.smt2');path.write_text(solver.to_smt2())
        rows.append(dict(form=name,old=old,new=new,result='UNSAT',query=str(path),sha256=d.sha(path.read_bytes()),
            data_access_bits=width,original_segment='DS',alternative_segment='DS',same_instruction_length=True,
            all_GPRs_compared=True,EFLAGS_unchanged=True,precondition='ZeroExtend16((BX+SI) mod 65536) == (EBX+ESI) mod 2^32',
            permissions='Same transaction arguments to unchanged segment/page machinery. Actual exception ROM evidence is separate.'))
    ds,ss=z.BitVecs('DS_base SS_base',32);offset=z.BitVec('offset',32)
    s=z.Solver();s.add(ds+offset!=ss+offset);assert s.check()==z.sat
    counterexample=str(s.model())
    (O/'proofs.json').write_text(json.dumps(dict(status='CONDITIONAL_MEMORY_TRANSACTION_IDENTITY',forms=rows,
        segment_change_counterexample=counterexample,segment_base_equality_alone_not_complete_descriptor_equivalence=True,
        preserved_requirements=['Selector and descriptor, default DS/SS or override','Access type and width, LOCK if present','CPL and segment/page rights','Instruction start and length'],
        COW='Read-only forms introduce no write. For stores, page protections and same write transaction still require concrete runtime validation.',
        no_386_WP='No CR0/WP setting is changed; no extra write or widening is introduced. Not independently modeled as an OS policy.',
        admitted_production_sites=0),indent=2)+'\n')
    print('MEMORY IDENTITY',len(rows),'proofs',flush=True)
if __name__=='__main__':main()
