"""Full-contract persistent SMT cache with CAS integrity and UNKNOWN budget retries."""
import hashlib,json,sqlite3,sys,time
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';sys.path.insert(0,str(O/'infrastructure'))
from content_cache import Store,lock
def prove(z,expression,contract,timeout=1500,precondition=None):
    precondition=z.BoolVal(True) if precondition is None else precondition
    query=z.Solver();query.add(precondition,expression);smt=query.to_smt2();key=hashlib.sha256(json.dumps(['v57x-proof-v2',smt,precondition.sexpr(),contract],sort_keys=True).encode()).hexdigest();root=O/'cache';root.mkdir(exist_ok=True);store=Store(root/'cas')
    with lock(root/'proof-locks'/key):
        db=sqlite3.connect(root/'proofs.sqlite',timeout=30);db.execute('PRAGMA journal_mode=WAL');db.execute('CREATE TABLE IF NOT EXISTS proofs(k TEXT PRIMARY KEY,ms INTEGER,result TEXT,record TEXT)')
        row=db.execute('SELECT ms,result,record FROM proofs WHERE k=?',(key,)).fetchone()
        if row:
            record=json.loads(row[2])
            if Store.validate(record['objects']) and (row[1]!='unknown' or row[0]>=timeout):db.close();return dict(record,cache_hit=True,SMT_queries_executed=0)
        query.set(timeout=timeout);began=time.monotonic();feasible=z.Solver();feasible.set(timeout=timeout);feasible.add(precondition);feasibility=str(feasible.check())
        answer=str(query.check()) if feasibility=='sat' else 'unknown' if feasibility=='unknown' else 'infeasible-precondition'
        objects=[dict(store.publish(smt.encode()),kind='SMT-LIB'),dict(store.publish(feasible.to_smt2().encode()),kind='precondition-feasibility')]
        result=dict(result=answer,proof_key=key,contract=contract,timeout_ms=timeout,seconds=time.monotonic()-began,objects=objects,
            counterexample=str(query.model()) if answer=='sat' else None,unknown_reason=(feasible.reason_unknown() if feasibility=='unknown' else query.reason_unknown()) if answer=='unknown' else None,
            cache_hit=False,SMT_queries_executed=2 if feasibility=='sat' else 1,precondition_result=feasibility,accepted_as_equivalence=answer=='unsat' and feasibility=='sat')
        db.execute('INSERT OR REPLACE INTO proofs VALUES(?,?,?,?)',(key,timeout,answer,json.dumps(result)));db.commit();db.close();return result
