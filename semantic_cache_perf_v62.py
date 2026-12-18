"""Persistent math-only cache; it never supplies source-entry certificates."""
import hashlib,json,sqlite3
from pathlib import Path
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as engine
from portable_arithmetic_proofs_v56 import dependency
capstone=dependency('capstone')
class Cache:
    def __init__(self,path):
        self.db=sqlite3.connect(path);self.db.execute('CREATE TABLE IF NOT EXISTS proofs(k TEXT PRIMARY KEY, result TEXT, query BLOB)');self.hits=0;self.misses=0;self.original=engine.prove
        self.model={p.name:sha(p) for p in [Path(engine.__file__),Path(engine.s.__file__),Path(engine.s.m.__file__),Path(engine.s.prior.__file__),Path(engine.s.d.__file__),Path(engine.s.v.__file__)]};self.version=engine.z.get_version_string();self.model['Capstone-version']=capstone.__version__
    def prove(self,old,new,live_flags=None,precondition=None):
        live=list(engine.s.m.FLAGS if live_flags is None else live_flags);condition='true' if precondition is None else precondition.sexpr();key=hashlib.sha256(json.dumps(dict(old=old.hex(),new=new.hex(),live=live,pre=condition,mode=32,ISA='386',models=self.model,Z3=self.version,scope='register-only final-state math'),sort_keys=True).encode()).hexdigest();hit=self.db.execute('SELECT result,query FROM proofs WHERE k=?',(key,)).fetchone()
        if hit:
            result=json.loads(hit[0]);payload=bytes(hit[1]);assert hashlib.sha256(payload).hexdigest()==result['query_SHA256'];dest=engine.OUT/'proofs-canonical'/(''+result['query_SHA256']+'.smt2');dest.parent.mkdir(parents=True,exist_ok=True)
            if not dest.exists():dest.write_bytes(payload)
            assert sha(dest)==result['query_SHA256'];self.hits+=1;return dict(result,query_path=str(dest),persistent_math_cache_hit=True,source_or_integration_certificate=False)
        self.misses+=1;result=self.original(old,new,live_flags,precondition)
        if result.get('result') in ['sat','unsat'] and result.get('query_path'):
            payload=Path(result['query_path']).read_bytes();assert hashlib.sha256(payload).hexdigest()==result['query_SHA256'];self.db.execute('INSERT OR IGNORE INTO proofs VALUES(?,?,?)',(key,json.dumps(result),payload));self.db.commit()
        return dict(result,persistent_math_cache_hit=False,source_or_integration_certificate=False)
    def close(self):self.db.close()
