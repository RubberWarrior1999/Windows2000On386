"""Reuse validated v57 core results, but never reuse absent/stale SSA evidence."""
import hashlib,json,sys
from pathlib import Path
import corpus_worker_v57x as worker
from content_cache import Store
worker.core.O=Path(__file__).resolve().parent/'reports/performance-v58/corpus'
original=worker.core.run
def reuse_or_run(jobfile):
    job=json.loads(Path(jobfile).read_text());result=worker.core.O/'jobs'/job['key']/'result.json'
    if result.exists():
        row=json.loads(result.read_text())
        if row.get('status')=='READ_ONLY_SCAN_COMPLETE' and row.get('engine_contract')==job['contract'] and Store.validate([row.get('cache_object',{})]):
            with Path(job['path']).open('rb') as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
            assert actual==job['sha256'];return
    original(jobfile)
worker.core.run=reuse_or_run
if __name__=='__main__':
    if sys.argv[1]=='--server':worker.server()
    else:
        result=worker.perform(sys.argv[1]);print(json.dumps(result));sys.exit(0 if result['ok'] else 1)
