"""Same conditional code-page footprint, using exact CFG reach predicates."""
import hashlib,inspect,json
from pathlib import Path
import validate_compact_v56 as v
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT


def main():
    out=OUT/'msvcrt-contract-r2';path=out/'fetch-pages.json';assert not path.exists()
    row=json.loads((out/'contract.json').read_text());z=v.z
    code=inspect.getsource(v.symbolic).replace('def symbolic(', 'def symbolic_pages(')
    code=code.replace('visited=set();returns=[]','visited=set();returns=[];reaches={}')
    anchor="reach=z.simplify(z.Or(*[condition for condition,state in inputs]));merged={}"
    assert code.count(anchor)==1;code=code.replace(anchor,anchor+';reaches[pc]=reach')
    code=code.replace('return returns[0],len(visited)','return returns[0],len(visited),reaches')
    scope=dict(v.__dict__);exec(compile(code,'v66-exact-CFG-reachability','exec'),scope)
    predicates=[]
    for key,hashkey,label in [('source','source_SHA256','original'),('alternative','alternative_SHA256','private')]:
        source=Path(row[key]);assert sha(source)==row[hashkey];p=v.f.d.pefile.PE(str(source));nodes=v.decode_function(p)
        _,_,reaches=scope['symbolic_pages'](p,'v66_page_'+label)
        assert all(pc>>12==(pc+i.size-1)>>12 for pc,i in nodes.items())
        pages={pc>>12 for pc in nodes};assert pages=={4,8}
        predicates.append({page:z.Or(*[reaches[pc] for pc in nodes if pc>>12==page]) for page in pages})
    results=[]
    for page in (4,8):
        solver=z.Solver();solver.set(timeout=15000);solver.add(z.Xor(predicates[0][page],predicates[1][page]))
        data=solver.to_smt2().encode();digest=hashlib.sha256(data).hexdigest();(out/('fetch-page-'+str(page)+'-'+digest+'.smt2')).write_bytes(data)
        result=solver.check();results.append(dict(page_RVA=page<<12,result=str(result),SHA256=digest));assert result==z.unsat
    negative=z.Solver();negative.add(z.Xor(predicates[0][8],z.Not(predicates[1][8])));assert negative.check()==z.sat
    path.write_text(json.dumps(dict(status='PASS_CONDITIONAL_CODE_PAGES',queries=results,negative_control='sat',
        unrestricted_control_word=True,generated_executor_SHA256=hashlib.sha256(code.encode()).hexdigest(),
        data_access_order='Unchanged argument WORD first; return DWORD last; no additional data access',
        scope='Same image page availability for admitted entry and CFG; transient internal PCs and undefined AF are not equated'),indent=2))
    (out/'fetch-page-executor.py').write_text(code);print('V66_CONDITIONAL_CODE_PAGE_PROOF_PASS',flush=True)


if __name__=='__main__':main()
