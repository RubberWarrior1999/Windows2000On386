"""Apply byte SSA to prior real-window groups without promoting their sites."""
import hashlib,time
from dxt_v64_common import R,OUT,SHARED,dependency,read,put,sha
from research_dxt_lanes_v63 import symbolic,G
from contract_library_v64 import ProofCache
import lane_ssa_v64 as S

def main():
    z=dependency('z3');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    cache=ProofCache(OUT/'SSA/cache',z);started=time.perf_counter();rows=[]
    sources=[('Windows2000',OUT.parent/'lane-research-v63/corpus-groups'),('Server2003',OUT/'server2003/groups')]
    for OS,folder in sources:
        for path in sorted(folder.glob('*.json')):
            previous=read(path);raw=previous.get('old',previous.get('original_hex'));mode=previous['mode'];ops=[]
            for ins in md.disasm(bytes.fromhex(raw),0):
                assert ins.mnemonic in ('mov','xchg') and all(o.type==cs.x86.X86_OP_REG for o in ins.operands)
                a,b=[ins.reg_name(o.reg) for o in ins.operands]
                ops.append(dict(operation=ins.mnemonic,destination=a,source=b,width=ins.operands[0].size*8,mode=mode,hex=ins.bytes.hex(),form='source'))
            assert ''.join(o['hex'] for o in ops)==raw
            owners={G.ALIASES[x][0] for op in ops for x in (op['source'],op['destination'])}
            registers=[name for name,(owner,_,_) in G.ALIASES.items() if owner in owners]
            result=S.synthesize(ops,registers,mode,seeds=[c['instructions'] for c in previous['candidates']],max_states=16000,beam=256)
            identity=dict(OS=OS,source_group_sha256=sha(path),model_sha256=sha(SHARED/'lane_ssa_v64.py'),mode=mode,observables='all_32_GPR_bytes_and_flags',scope='grammar endpoint; no image applicability certificate')
            a=symbolic(raw,mode,z,cs)
            for candidate in result['candidates']:
                b=symbolic(candidate['hex'],mode,z,cs)
                proof=cache.equivalence(z.BoolVal(True),G.different(a,b,z),dict(identity,original=raw,alternative=candidate['hex']),paths=[z.BoolVal(True)])
                assert proof['normal_state_proved'];candidate['v64_proof']=proof
            oldset={c['hex'] for c in previous['candidates']};newset={c['hex'] for c in result['candidates']};assert oldset<=newset
            row=dict(OS=OS,source=str(path),original=raw,prior=len(oldset),alternatives=len(newset),new=len(newset-oldset),old_best=min(c['bytes'] for c in previous['candidates']),best=min(c['bytes'] for c in result['candidates']),dead_instructions=len(ops)-len(result['byte_liveness']['simplified']),transitions=result['metrics']['transitions'])
            result.update(identity=identity,summary=row,certified_bytes=0,global_optimality=False)
            put('SSA/groups/'+OS+'-'+path.name,result);rows.append(row)
    put('SSA/summary.json',dict(rows=rows,groups=len(rows),new_alternatives=sum(r['new'] for r in rows),improved_groups=sum(r['best']<r['old_best'] for r in rows),retained_prior=sum(r['prior'] for r in rows),transitions=sum(r['transitions'] for r in rows),proofs=sum(r['alternatives'] for r in rows),cache_metrics=cache.metrics,seconds=time.perf_counter()-started,certified_bytes=0))
    print('SSA completed',len(rows),'groups; new',sum(r['new'] for r in rows),flush=True)

if __name__=='__main__':main()
