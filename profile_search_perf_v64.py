"""Profile-derived heat hints and value-only lemma normalization; no certificates."""
import inspect,json,time
from perf_storage_v59 import R,sha
import active_synthesis_perf_v62 as active
import lemma_search_perf_v63 as prior
from search_priority_perf_v62 import install
from semantic_cache_perf_v62 import Cache
e=prior.e;z=e.z;OUT=R/'reports/performance-v64'

class Values(prior.ValueSignatureCache):
    def __init__(self,path):
        super().__init__(path);self.model_SHA['v64_canonicalizer']=sha(__file__);self.ring_rewrites=0
    def canonical(self,expression):
        value=super().canonical(expression)
        if not z.is_bv(value):return value
        width=value.size();limit=(1<<width)-1;terms={};constant=0
        def linear(x,k=1):
            nonlocal constant
            if z.is_bv_value(x):constant=(constant+k*x.as_long())&limit;return
            if z.is_app_of(x,z.Z3_OP_BADD):
                for t in x.children():linear(t,k)
                return
            if z.is_app_of(x,z.Z3_OP_BNEG):linear(x.arg(0),-k);return
            if z.is_app_of(x,z.Z3_OP_BSUB):linear(x.arg(0),k);linear(x.arg(1),-k);return
            if z.is_app_of(x,z.Z3_OP_BMUL) and x.num_args()==2:
                a,b=x.children()
                if z.is_bv_value(a):linear(b,k*a.as_long());return
                if z.is_bv_value(b):linear(a,k*b.as_long());return
            if z.is_app_of(x,z.Z3_OP_BSHL) and z.is_bv_value(x.arg(1)):
                n=x.arg(1).as_long()
                if n<width:linear(x.arg(0),k*(1<<n))
                return
            key=x.sexpr();old=terms.get(key,(x,0));terms[key]=(x,(old[1]+k)&limit)
        linear(value);result=z.BitVecVal(constant,width)
        for key,(x,k) in sorted(terms.items()):
            if k:result+=x*z.BitVecVal(k,width)
        result=z.simplify(result)
        if result.sexpr()!=value.sexpr():self.ring_rewrites+=1
        return result

def heat_key(chunk,heat):
    start=chunk[0].address;end=chunk[-1].address+chunk[-1].size
    inside=sum(n for at,n in heat.items() if start<=at<end)
    distance=min((abs(start-at) for at in heat),default=2**32)
    return (-inside,distance,-len(chunk),start)

def main():
    folder=OUT/'profile-search';folder.mkdir(exist_ok=False);install();e.OUT=OUT
    registry=json.loads((R/'reports/performance-v63/lemmas/result.json').read_text());assert sum(x['result']=='unsat' for x in registry['queries'])==24
    for row in registry['queries']:assert sha(R/'reports/performance-v63/lemmas'/(row['query_SHA256']+'.smt2'))==row['query_SHA256']
    rows=json.loads((OUT/'callers/result.json').read_text())['rows'];values=Values(folder/'values.sqlite');proofs=Cache(folder/'proofs.sqlite');e.signature=values;e.prove=proofs.prove
    try:
        for module in ['crypt32.dll','rpcrt4.dll']:
            observed=[r for r in rows if r.get('module',{}).get('name')==module and r.get('image')];assert observed
            heat={}
            for r in observed:heat[r['return_RVA']]=heat.get(r['return_RVA'],0)+r['hits']
            source=inspect.getsource(active.analyze);old="runs.sort(key=lambda p:(-int(any(i.mnemonic=='neg' for i in p[0]) and any(i.mnemonic=='and' for i in p[0])),-len(p[0]),p[0][0].address))";assert source.count(old)==1;source=source.replace(old,'runs.sort(key=lambda p:heat_key(p[0],HEAT))')
            scope=dict(active.__dict__,HEAT=heat,heat_key=heat_key);exec(compile(source,'v64-profile-hint-register-search','exec'),scope)
            seed=observed[0];row=dict(module=module,path=seed['image'],sha256=seed['image_SHA256']);assert sha(row['path'])==row['sha256'];result=scope['analyze'](row,4)
            result.update(callsite_heat=heat,heat_is_not_measured_basic_block_frequency=True,exceptions_can_prevent_return_block_execution=True,all_24_value_lemmas_registry_bound=True,new_unique_discoveries_not_claimed=True,production_promoted=False)
            (folder/(module+'.json')).write_text(json.dumps(result,indent=2));print('PROFILE_SEARCH',module,result['attempts'],len(result['sites']),flush=True)
        (folder/'receipt.json').write_text(json.dumps(dict(value_hits=values.hits,value_misses=values.misses,ring_normalizations=values.ring_rewrites,low_mask_rewrites=values.rewrites,context_proof_hits=proofs.hits,context_proof_misses=proofs.misses,proof_registry_SHA256=sha(R/'reports/performance-v63/lemmas/result.json'),profile_hints_are_not_block_frequency_certificates=True,production_promoted=False),indent=2))
    finally:e.signature=values.original;e.prove=proofs.original;values.close();proofs.close()
if __name__=='__main__':main()
