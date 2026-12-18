"""Reusable value lemmas accelerate a prefilter; final context proofs remain mandatory."""
import argparse,hashlib,json,sqlite3,time
from pathlib import Path
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v63';z=e.z

def build_lemmas():
    folder=OUT/'lemmas';folder.mkdir(exist_ok=False);rows=[]
    for width in [8,16,32]:
        x,y,m,n=z.BitVecs('x y m n',width);low=(m&(m+1))==0
        families=[('AND-merge',(x&m)&n,x&(m&n),z.BoolVal(True)),
            ('low-mask-neg',(-(x&m))&m,(-x)&m,low),
            ('xor-cancel',(x^y)^y,x,z.BoolVal(True)),
            ('double-neg',-(-x),x,z.BoolVal(True)),
            ('add-neg-cancel',(x+y)+(-y),x,z.BoolVal(True))]
        families += [('affine-'+str(k),x*k,x+(x<<shift),z.BoolVal(True)) for k,shift in [(3,1),(5,2),(9,3)]]
        for name,a,b,guard in families:
            q=z.Solver();q.set(timeout=5000);q.add(guard,a!=b);answer=str(q.check());assert answer=='unsat'
            text=q.to_smt2();digest=hashlib.sha256(text.encode()).hexdigest();(folder/(digest+'.smt2')).write_bytes(text.encode())
            rows.append(dict(name=name,width=width,result=answer,query_SHA256=digest,flags_or_memory_certificate=False))
        q=z.Solver();q.add(((-(x&m))&m)!=((-x)&m));assert q.check()==z.sat
        text=q.to_smt2();digest=hashlib.sha256(text.encode()).hexdigest();(folder/(digest+'.smt2')).write_bytes(text.encode())
        rows.append(dict(name='low-mask-neg-without-guard',width=width,result='sat',query_SHA256=digest,counterexample=str(q.model()),permanent_rejection_regression=True))
    report=dict(queries=rows,value_only=True,source_SHA256=sha(__file__),Z3=z.get_version_string(),whole_context_query_still_required=True)
    (folder/'result.json').write_text(json.dumps(report,indent=2));print('VALUE_LEMMAS',len(rows))

class ValueSignatureCache:
    def __init__(self,path):
        self.db=sqlite3.connect(path);self.db.execute('CREATE TABLE IF NOT EXISTS values_cache(key TEXT PRIMARY KEY,canonical TEXT NOT NULL,signature TEXT NOT NULL)')
        self.original=e.signature;self.hits=self.misses=self.rewrites=0
        self.lemma_SHA=sha(OUT/'lemmas/result.json')
        self.model_SHA={str(Path(m.__file__).resolve()):sha(m.__file__) for m in [e,e.s,e.s.m,e.s.d,e.s.prior,e.s.v]}
    def canonical(self,expr):
        # Recurse over expression DAGs, not instruction-text patterns.
        if not z.is_app(expr):return expr
        children=[self.canonical(x) for x in expr.children()]
        result=expr.decl()(*children) if children else expr
        if z.is_bv(result) and z.is_app_of(result,z.Z3_OP_BAND) and result.num_args()==2:
            a,b=result.children();mask=b if z.is_bv_value(b) else a if z.is_bv_value(a) else None
            term=a if mask is b else b
            if mask is not None:
                value=mask.as_long();width=mask.size();limit=(1<<width)-1
                if value&((value+1)&limit)==0:
                    inner=None
                    if z.is_app_of(term,z.Z3_OP_BNEG):inner=term.arg(0)
                    elif z.is_app_of(term,z.Z3_OP_BMUL) and term.num_args()==2:
                        t0,t1=term.children()
                        if z.is_bv_value(t0) and t0.as_long()==limit:inner=t1
                        elif z.is_bv_value(t1) and t1.as_long()==limit:inner=t0
                    if inner is not None and z.is_app_of(inner,z.Z3_OP_BAND) and inner.num_args()==2:
                        p,q=inner.children();x=p if z.eq(q,mask) else q if z.eq(p,mask) else None
                        if x is not None:result=(-x)&mask;self.rewrites+=1
        return z.simplify(result)
    def __call__(self,state):
        expressions=[self.canonical(state['regs'][r]).sexpr() for r in e.s.R]
        canonical=json.dumps(dict(ISA='386',mode=32,role='VALUE_PREFILTER_ONLY',expressions=expressions,lemmas=self.lemma_SHA,models=self.model_SHA,Z3=z.get_version_string()),sort_keys=True)
        key=hashlib.sha256(canonical.encode()).hexdigest();row=self.db.execute('SELECT canonical,signature FROM values_cache WHERE key=?',(key,)).fetchone()
        if row:
            assert row[0]==canonical;self.hits+=1;return tuple(json.loads(row[1]))
        self.misses+=1;value=self.original(state)
        self.db.execute('INSERT INTO values_cache VALUES(?,?,?)',(key,canonical,json.dumps(value)));self.db.commit();return value
    def close(self):self.db.close()

def search(modules,budget):
    import active_synthesis_perf_v62 as previous
    from search_priority_perf_v62 import install
    from semantic_cache_perf_v62 import Cache
    e.OUT=OUT;install();folder=OUT/'active-synthesis';folder.mkdir(exist_ok=True)
    values=ValueSignatureCache(OUT/'value-signatures.sqlite');proofs=Cache(OUT/'context-proofs.sqlite');e.signature=values;e.prove=proofs.prove
    try:
        inv=json.loads((R/'reports/performance-v62/active-inventory.json').read_text())
        for row in inv['images']:
            if row['module'] not in modules:continue
            target=folder/(row['module']+'.json')
            if target.exists():continue
            assert sha(row['path'])==row['sha256']
            result=previous.analyze(row,budget);target.write_text(json.dumps(result,indent=2));print('SOURCE_BOUND_SEARCH',row['module'],result['attempts'],len(result['sites']),flush=True)
        receipt=dict(value_cache_hits=values.hits,value_cache_misses=values.misses,guarded_lemma_rewrites=values.rewrites,context_proof_cache_hits=proofs.hits,context_proof_cache_misses=proofs.misses,
            value_cache_does_not_certify_flags_or_memory=True,queries_bound_to_context=True,new_discoveries_not_deduplicated_against_v62=False,production_promoted=False)
        name=folder/('receipt-'+str(time.time_ns())+'.json');name.write_text(json.dumps(receipt,indent=2));print(json.dumps(receipt))
    finally:e.signature=values.original;values.close();proofs.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('command',choices=['lemmas','search']);p.add_argument('--modules',nargs='+',default=['kernel32.dll','ntdll.dll','hal.dll']);p.add_argument('--budget',type=int,default=4);a=p.parse_args()
    build_lemmas() if a.command=='lemmas' else search(a.modules,a.budget)
