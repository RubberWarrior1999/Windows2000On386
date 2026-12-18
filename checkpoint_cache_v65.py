"""Compact checkpoint and warm replay of the transactional proof cache."""
import hashlib,sqlite3,collections,time
from dxt_v65 import *
from contract_cache_v65 import TransactionCache
from contract_library_v64 import canonical,digest
def main():
    z=dependency('z3');cache=TransactionCache(O/'optimized/SSA/cache',z);started=time.perf_counter();counts=collections.Counter();checked=0;examples=[]
    # A WAL checkpoint keeps a single compact database after all writers ended.
    cache.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    for key,content,raw in cache.db.execute('SELECT request_key,content_key,payload FROM proof ORDER BY request_key'):
        assert digest(raw)==content;record=__import__('json').loads(raw);assert digest(canonical(record['request']))==key;counts[record['status']]+=1;checked+=1
        if len(examples)<64:examples.append((key,record))
    for key,record in examples:
        request=record['request'];formula=z.And(*z.parse_smt2_string(request['smt']));result=cache.query(formula,request['contract'],max(3000,record['timeout_ms']))
        assert result['key']==key and result['reused'] and result['status']==record['status']
    assert cache.metrics['solved']==0
    groups=[]
    for path in sorted((O/'optimized/SSA/groups').glob('*.json')):
        d=read(path);original=Path(d['summary']['source']);assert sha(original)==d['identity']['source_group_sha256'];groups.append(dict(path=str(path),sha256=sha(path),input=str(original),input_sha256=sha(original),budgets=d['budgets'],candidates=len(d['candidates'])))
    models=[R/'dxt_ssa_corpus_v64.py',R/'dxt_v65.py',R.parent/'superopt-shared-ssa-v61/contract_cache_v65.py',R.parent/'superopt-shared-ssa-v61/lane_search_v65.py',R.parent/'superopt-shared-ssa-v61/lane_ssa_v64.py']
    save('optimized/checkpoint.json',dict(groups=groups,models=[dict(path=str(p),sha256=sha(p)) for p in models],validated_cache_records=checked,statuses=dict(counts),warm_queries=64,new_SMT_checks=0,metrics=cache.metrics,seconds=time.perf_counter()-started,scope='Content/contract integrity plus 64 warm query replays. Does not prove SQLite is an independent SMT verifier; no integration certificate'))
    cache.db.close();print('Cache integrity',checked,'records; warm queries',64,'zero new SMT')
if __name__=='__main__':main()
