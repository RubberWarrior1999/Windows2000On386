"""Local DIV10 dispatch contract, explicitly conditional on closed entries."""
import collections,json,struct
from perf_storage_v59 import R,OUT,sha
from portable_arithmetic_proofs_v56 import dependency
from combined_synthesis_v57x import decoded,g

def main():
    dest=OUT/'compaction/dispatch-contract';dest.mkdir(exist_ok=False)
    z,cs,pe=[dependency(n) for n in ['z3','capstone','pefile']];source=R/'installer-v44/user/eedd747a70c0a509-kernel32.dll';assert sha(source)=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    image=pe.PE(str(source));base=image.OPTIONAL_HEADER.ImageBase;md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;start,end=0x4d866,0x4da5e
    ins={i.address:i for i in md.disasm(image.get_data(start,end-start),start)};targets=[x-base for x in struct.unpack('<9I',image.get_data(end,36))];assert all(t in ins for t in targets)
    assert image.get_data(0x4d92a,12).hex()=='83f8087743ff24855eda5b7c'
    edges={a:[] for a in ins}
    for at,i in ins.items():
        nxt=at+i.size
        if i.mnemonic.startswith('ret'):continue
        if at==0x4d92f:edges[at]=targets[:];continue
        if i.group(cs.CS_GRP_JUMP):
            assert len(i.operands)==1 and i.operands[0].type==cs.x86.X86_OP_IMM
            edges[at].append(i.operands[0].imm)
            if i.mnemonic!='jmp':edges[at].append(nxt)
        else:edges[at].append(nxt)
        assert all(x in ins for x in edges[at])
    reachable=set();todo=[start]
    while todo:
        a=todo.pop()
        if a in reachable:continue
        reachable.add(a);todo.extend(edges[a])
    pred=collections.defaultdict(set)
    for a,ends in edges.items():
        for b in ends:pred[b].add(a)
    dom={n:({start} if n==start else reachable.copy()) for n in reachable};changed=True
    while changed:
        changed=False
        for n in sorted(reachable-{start}):
            value={n}|set.intersection(*(dom[p] for p in pred[n]&reachable))
            if value!=dom[n]:dom[n]=value;changed=True
    assert {0x4d917,0x4d922,0x4d92a,0x4d92d}<=dom[0x4d92f]
    initial={r:z.BitVec('entry_'+r,32) for r in g.GPRS};old=image.get_data(0x4d922,11);new=bytes.fromhex('29da8d1c1a4883f808');a=decoded(old,initial,z,cs);b=decoded(new,initial,z,cs)
    pre=initial['ebx']==10*initial['eax']+initial['edx'];difference=z.Or(*[a['regs'][r]!=b['regs'][r] for r in g.GPRS],*[a['flags'][f]!=b['flags'][f] for f in a['flags']]);proofs=[]
    def query(name,condition,expect):
        solver=z.Solver();solver.set(timeout=30000);solver.add(condition);answer=str(solver.check());(dest/(name+'.smt2')).write_text(solver.to_smt2());assert answer==expect,(name,answer)
        row=dict(name=name,result=answer)
        if answer=='sat':row['counterexample']={r:solver.model().eval(v,model_completion=True).as_long() for r,v in initial.items()}
        proofs.append(row);return row
    query('precondition-feasible',pre,'sat');query('all-GPR-six-flags',z.And(pre,difference),'unsat')
    q=initial['eax'];dispatch=z.Not(z.UGT(q-1,z.BitVecVal(8,32)))
    query('table-bounds',z.And(dispatch,z.Or(z.ULT(q-1,0),z.UGT(q-1,8))),'unsat')
    ea_old=z.BitVecVal(base+end,32)+4*a['regs']['eax'];ea_new=z.BitVecVal(base+end,32)+4*b['regs']['eax']
    query('dispatch-memory-state',z.And(pre,dispatch,z.Or(ea_old!=ea_new,difference)),'unsat')
    ce=query('unrestricted-interior-entry',z.And(dispatch,difference),'sat')
    # Replay the stored model as a permanent concrete regression obligation.
    concrete=[v==ce['counterexample'][r] for r,v in initial.items()]
    query('replay-interior-entry-counterexample',z.And(*concrete,dispatch,difference),'sat')
    result=dict(status='LOCAL_DISPATCH_PROVED_CONDITIONALLY_NOT_INTEGRATED',image_SHA256=sha(source),function=[start,end],table_RVA=end,table_targets=targets,normal_entry=start,dispatch=0x4d92f,dominators=sorted(dom[0x4d92f]),proofs=proofs,exception_scope='Same complete GPRs, six arithmetic flags and table-read address at JMP under the DIV relation; transformed instruction PCs differ. #DE-producing DIV remains unchanged. Does not certify instruction-fetch faults, external recovery tables, asynchronous observation or all interior entries.',non_arithmetic_flags_not_written_by_the_arithmetic_instructions=True,TF_RF_event_sequence_certified=False,all_interior_entries_closed=False,global_indirect_entries_closed=False,code_observers_closed=False,bytes_potential=2,bytes_certified=0,bytes_reused=0,production_promoted=False)
    (dest/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(dict(status=result['status'],queries=[(p['name'],p['result']) for p in proofs],certified_bytes=0),indent=2))

if __name__=='__main__':main()
