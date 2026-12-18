"""Persist/replay each SAT witness; UNKNOWN is retained as rejection only."""
import json,sys
import superopt_ssa_v55 as s
import superopt_chains_v55 as dp
O=s.O;z=s.z
def main():
    windows=json.loads((O/'merged-catalog.json').read_text())['windows']
    # Reconstruct every hypothesis for the exact catalogued programs so that
    # data counterexamples, not just successful alternatives, are reusable.
    if '--replay-only' not in sys.argv:
        for row in windows:
            s.PROOF_CONTEXT=dict(name=row['name'],original=row['original'],classification='SYNTHETIC_REGRESSION')
            dp.optimize(bytes.fromhex(row['original']))
    unique={}
    path=O/'counterexamples.jsonl'
    if path.exists():
        for line in path.read_text(encoding='utf-8').splitlines():
            row=json.loads(line);unique[row['id']]=row
    passed=0;unknown=0
    for row in unique.values():
        assert not row['accepted']
        if row['result']=='unknown':unknown+=1;continue
        solver=z.Solver();solver.set(timeout=1500)
        solver.add(z.parse_smt2_string(row['query']+'\n(assert '+row['witness']+')'))
        assert solver.check()==z.sat,row['id'];passed+=1
    s.v.dump(O/'counterexample-regressions.json',dict(status='PASS',unique_SAT_witnesses_replayed=passed,
        UNKNOWN_records_rejected=unknown,all_records_retained=str(path),no_timeout_promoted=True,
        replay='Original query plus its concrete witness constraints; every unique recorded SAT witness is replayed.',
        production_approved=0))
    print('PERMANENT COUNTEREXAMPLES PASS',passed,'UNKNOWN kept rejected',unknown,flush=True)
if __name__=='__main__':main()
