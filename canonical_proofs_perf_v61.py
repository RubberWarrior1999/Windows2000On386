"""Preserve CRLF originals; bind canonical SMT bytes and replay each query."""
import hashlib,json
from synth_x86_perf_v61 import OUT,z
from perf_storage_v59 import sha
def main():
    dest=OUT/'proofs-canonical';dest.mkdir(exist_ok=True);rows=[]
    for path in (OUT/'proofs').glob('*.smt2'):
        payload=path.read_text().encode();digest=hashlib.sha256(payload).hexdigest();assert digest==path.stem;target=dest/path.name
        if not target.exists():target.write_bytes(payload)
        assert sha(target)==digest
        solver=z.Solver();solver.set(timeout=10000);solver.from_string(payload.decode());result=str(solver.check());assert result in ['sat','unsat']
        rows.append(dict(original=str(path),original_raw_SHA256=sha(path),canonical=str(target),canonical_SHA256=digest,only_line_ending_serialization_changed=True,replayed_result=result,original_retained=True))
    byid={r['canonical_SHA256']:r['replayed_result'] for r in rows};bound=0
    for report in (OUT/'synthesis-r2').glob('*.json'):
        for site in json.loads(report.read_text()).get('sites',[]):
            for alt in site['result']['alternatives']:
                assert alt['proof']['proved'] and byid[alt['proof']['query_SHA256']]=='unsat';bound+=1
    (OUT/'proof-serialization-audit.json').write_text(json.dumps(dict(status='CANONICAL_SMT_BYTES_BOUND_AND_REPLAYED',rows=rows,proved_corpus_alternatives_bound_to_UNSAT=bound,scope='Initial filenames/result IDs hashed LF text, while Windows text output encoded CRLF. Original files and reports retained; canonical files match recorded query IDs byte-for-byte. Solver semantics unchanged; each canonical query replayed. Future writes use bytes and verify the digest.'),indent=2));print('CANONICAL',len(rows),'SMT queries replayed;',bound,'corpus alternatives bound to UNSAT; original CRLF files retained')
if __name__=='__main__':main()
