"""Preserve the original CRLF artifacts, then restore their declared UTF-8 bytes."""
import hashlib,json,zipfile
from perf_storage_v59 import R,sha

def main():
    folder=R/'reports/performance-v63/lemmas';dest=folder/'serialization-before.zip';assert not dest.exists()
    files=[folder/'result.json',*sorted(folder.glob('*.smt2'))]
    old={p.name:sha(p) for p in files}
    with zipfile.ZipFile(dest,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for p in files:z.write(p,p.name)
    with zipfile.ZipFile(dest) as z:
        assert z.testzip() is None
        for name,digest in old.items():assert hashlib.sha256(z.read(name)).hexdigest()==digest
    rows=json.loads((folder/'result.json').read_text())['queries'];changed=[]
    for x in rows:
        path=folder/(x['query_SHA256']+'.smt2');raw=path.read_bytes();fixed=raw.replace(b'\r\n',b'\n');assert hashlib.sha256(fixed).hexdigest()==x['query_SHA256']
        if raw!=fixed:path.write_bytes(fixed);changed.append(dict(path=path.name,before_SHA256=hashlib.sha256(raw).hexdigest(),after_SHA256=sha(path)))
    report=dict(original_archive_SHA256=sha(dest),original_files=old,normalized=changed,only_CRLF_to_LF=True,declared_SMT_query_bytes_now_match=True,no_equations_or_preconditions_changed=True,proofs_require_final_replay=True)
    (folder/'serialization-repair.json').write_text(json.dumps(report,indent=2));print('LEMMA_SERIALIZATION_REPAIRED',len(changed))
if __name__=='__main__':main()
