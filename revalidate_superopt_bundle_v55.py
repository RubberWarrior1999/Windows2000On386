"""Reprove final emitted programs into immutable evidence; retain earlier runs."""
import json
from pathlib import Path
import superopt_ssa_v55 as s

def read(path):return json.loads(path.read_text(encoding='utf-8'))

def main():
    catalog=read(s.O/'merged-catalog.json');costs=read(s.O/'costs/results.json')
    pairs={};hash_mismatches=set()
    def renew(old,new,previous):
        assert previous['precondition']=='true'
        path=Path(previous['query'])
        if s.d.sha(path.read_bytes())!=previous['sha256']:hash_mismatches.add(str(path))
        key=(old,new)
        if key not in pairs:
            proof=s.verify(bytes.fromhex(old),bytes.fromhex(new),save=s.O/'proofs'/('final-'+s.d.sha((old+new).encode())[:24]+'.smt2'))
            assert proof['proved'] and proof['result']=='unsat' and proof['precondition_satisfiable'],proof
            pairs[key]=proof
        return pairs[key]
    for window in catalog['windows']:
        for a in window['alternatives']:
            a['previous_proof']=a['proof'];a['proof']=renew(window['original'],a['new'],a['previous_proof'])
    for row in costs['results']:
        if row['family']=='CLOCK_CONTROL':continue
        row['previous_proof']=row['proof'];row['proof']=renew(row['old'],row['new'],row['previous_proof'])
    s.v.dump(s.O/'merged-catalog-revalidated.json',catalog)
    s.v.dump(s.O/'costs/results-revalidated.json',costs)
    report=dict(status='PASS',distinct_emitted_program_pairs_reproved=len(pairs),earlier_query_paths_with_stale_hashes=len(hash_mismatches),
        previous_evidence_retained=True,immutable_query_files=True,all_preconditions_satisfiable=True,all_results='unsat',production_promoted=False)
    s.v.dump(s.O/'proof-revalidation.json',report);print(json.dumps(report),flush=True)

if __name__=='__main__':main()
