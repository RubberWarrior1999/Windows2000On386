"""Differential CPL3 components plus independent conditional memory contracts."""
import inspect,random
from dxt_v65 import *
from contract_library_v64 import ProofCache
from dxt_shared_v61 import candidate
def main():
    import components_v61 as C
    source=inspect.getsource(C.shared_trial).replace('return dict(endpoint=state(u),','return dict(stack=bytes(u.mem_read(STACK-8192,16384)).hex(),endpoint=state(u),')
    ns=dict(C.__dict__);exec(compile(source,'v65-extra-stack-observer','exec'),ns);trial=ns['shared_trial']
    inv,h,im,iat,identity,old,new=candidate();raw128=(V64/'domains/contextual-128.bin').read_bytes();rows=[]
    for seed in range(64):
        for mode in ('recognized','up_signature','iat_hook','code_hook','readonly','unmapped'):
            a=trial(old,h['start'],iat,identity,seed,mode)
            for label,body in [('142',new),('128',raw128)]:
                b=trial(body,h['start'],iat,identity,seed,mode);equal=a==b
                row=dict(seed=seed,mode=mode,variant=label,passed=equal and not b['error'] and b['reached_end'],CPL=b['CPL'],fault_count=len(b['faults']))
                if not row['passed']:row.update(original=a,alternative=b)
                rows.append(row)
        if seed%8==0:save('DXT/progress.json',dict(seeds=seed+1,trials=len(rows)))
    save('DXT/differential.json',dict(cases=rows,comparisons=len(rows),passed=sum(r['passed'] for r in rows),seed_range=[0,63],bodies={'151':sha(V64/'domains/original-151.bin'),'142':sha(V64/'domains/XCHG-142.bin'),'128':sha(V64/'domains/contextual-128.bin')},scope='New deterministic component execution in Unicorn CPL3, includes all mapped 16KiB stack and full GPR/flags endpoints, model permission repair; not Windows MM/COW or physical exception certification',integration_certificate=None))
    z=dependency('z3');cache=ProofCache(O/'DXT/SMT',z);base,at=z.BitVecs('base at',32);mem=z.Array('M',z.BitVecSort(32),z.BitVecSort(8));value=z.BitVec('saved',32)
    def write(m,start,v,width):
        for n in range(width):m=z.Store(m,start+n,z.Extract(8*n+7,8*n,v))
        return m
    proofs=[];identity=dict(OS='Windows2000',image_sha256=im['image_sha256'],helper_RVA=h['start'],scope='conditional local byte-memory model; no Windows applicability certificate')
    first=write(mem,base,value,4);over=z.BitVec('overwrite',32)
    full=write(first,base,over,4);direct=write(mem,base,over,4)
    for name,domain,bad,expected in [
        ('full-kill',z.BoolVal(True),full!=direct,'unsat'),
        ('halfword-kill',z.BoolVal(True),write(first,base,z.Extract(15,0,over),2)!=write(mem,base,z.Extract(15,0,over),2),'sat'),
        ('separated-observer',z.And(*[at!=base+n for n in range(4)]),z.Select(first,at)!=z.Select(mem,at),'unsat'),
        ('escaped-alias-observer',z.BoolVal(True),z.Select(first,at)!=z.Select(mem,at),'sat')]:
        theorem=cache.equivalence(domain,bad,dict(identity,name=name),paths=[z.BoolVal(True)]);assert theorem['domain']['status']=='sat' and theorem['equivalence']['status']==expected;proofs.append(dict(name=name,proof=theorem))
    save('DXT/local-contracts.json',dict(proofs=proofs,cache_metrics=cache.metrics,closures=['Full four-byte overwrite kills prior store for all initial memory','Disjoint-byte observer unaffected under explicit nonalias premise'],open=['Actual asynchronous readers/escaped pointers','Fault state before overwrite','Memory XCHG locking/concurrency','Windows COW and mapping lifetime','Instruction-fetch observers'],certified_bytes=0))
    update('DXT-local-contracts','partial',dict(comparisons=len(rows),passed=sum(r['passed'] for r in rows),local_queries=cache.metrics),['Local normal-state properties do not close Windows exceptional or concurrent applicability'])
    print('DXT differential',sum(r['passed'] for r in rows),'/',len(rows),flush=True)
if __name__=='__main__':main()
