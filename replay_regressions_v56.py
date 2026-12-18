"""Replay actual saved SAT witnesses; UNKNOWN is retained and never admitted."""
import json
import constant_fold_v56 as f

def main():
    path=f.O/'counterexamples.jsonl';unique={}
    for line in path.read_text(encoding='utf-8').splitlines():
        row=json.loads(line);unique[row['id']]=row
    replayed=0;unknown=[]
    for key,row in unique.items():
        assert row['accepted'] is False
        if row['result']=='unknown':unknown.append(key);continue
        assert row['result']=='sat';solver=f.z.Solver();solver.set(timeout=3000)
        solver.from_string(row['query']+'\n(assert '+row['witness']+')\n');assert solver.check()==f.z.sat,key;replayed+=1
    report=dict(status='PASS',unique_SAT_witnesses_replayed=replayed,UNKNOWN_records_rejected=len(unknown),unknown_ids=unknown,
        note='A later distinct UNSAT query can establish a candidate; no earlier UNKNOWN query is counted as a proof.',production_promoted=False)
    f.s.v.dump(f.O/'counterexample-regressions.json',report);print('V56 REGRESSIONS PASS',replayed,'SAT;',len(unknown),'UNKNOWN retained as non-proofs',flush=True)

if __name__=='__main__':main()
