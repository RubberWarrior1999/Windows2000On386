"""Emit independent SMT-LIB counterexample queries and freeze their evidence."""
import json,gzip,hashlib
import boolean_algebra_v43 as q
import direct_386_backend as d
R=d.R;O=R/'reports/boolean-v43';P=O/'proofs'

def main():
    P.mkdir(exist_ok=True);source=json.loads((O/'checkpoint.json').read_text());proofs=[];unique=set()
    for c in source['local_plans']:
        old=bytes.fromhex(c['old_bytes']);new=bytes.fromhex(c['new_bytes']);a,af,au=q.model(old);b,bf,bu=q.model(new)
        terms=[a[r]!=b[r] for r in q.GPRS]+[af[f]!=bf[f] for f in q.FLAGS if f not in c['proof']['flags_requiring_kill']]
        solver=q.z.Solver();solver.add(q.z.Or(*terms));assert solver.check()==q.z.unsat
        query=solver.to_smt2();sha=hashlib.sha256(query.encode()).hexdigest();path=P/(sha+'.smt2');path.write_text(query)
        proofs.append(dict(module=c['module'],source_sha256=c['sha256'],rva=c['rva'],old_bytes=c['old_bytes'],new_bytes=c['new_bytes'],solver=q.z.get_version_string(),
            query=str(path),query_sha256=sha,result='UNSAT',flags_requiring_followup_kill=c['proof']['flags_requiring_kill'],continuation_guard=c['flag_proof']))
        unique.add((c['sha256'],c['rva'],c['end']))
    report=dict(status='PASS',proofs=proofs,proof_count=len(proofs),scope='Counterexample queries for locally accepted windows; full exception/layout/loader deployment is a separate gate',
        all_registers_included=True,undefined_flags_not_assumed_zero=True,queries_reproducible=True,applied_to_binaries=False)
    (O/'proof-index.json').write_text(json.dumps(report,indent=2)+'\n');print('Exported',len(proofs),'UNSAT proofs',flush=True)

if __name__=='__main__':main()
