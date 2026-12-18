"""Separate retained core discoveries from the latest combined job disposition."""
import argparse,collections,json,sqlite3
from perf_storage_v59 import R,OUT,sha
import corpus_pipeline_v57x as pipeline
from content_cache import Store

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--name',default='preserved-core-audit.json');args=ap.parse_args();assert '/' not in args.name and '\\' not in args.name and args.name.endswith('.json')
    folder=OUT/'corpus';rows=[];digests={}
    with sqlite3.connect('file:'+str(folder/'pipeline.sqlite')+'?mode=ro',uri=True) as db:
        jobs={k:dict(state=s,payload=json.loads(p),result=json.loads(r) if r else None) for k,s,p,r in db.execute('SELECT k,state,payload,result FROM jobs')}
    assert not any(j['state']=='RUNNING' for j in jobs.values())
    for path in sorted((folder/'jobs').glob('*/result.json')):
        core=json.loads(path.read_text())
        if core.get('status')!='READ_ONLY_SCAN_COMPLETE':continue
        key=path.parent.name;job=jobs.get(key,dict(state='NOT_REGISTERED_IN_THIS_QUEUE',payload={},result=None));source=core['source'];checks={}
        try:
            if source not in digests:digests[source]=sha(source)
            checks['source_SHA256_matches']=digests[source]==core['source_sha256']==job['payload'].get('sha256')
            checks['CAS_matches']=Store.validate([core.get('cache_object',{})])
            checks['contract_matches']=core['engine_contract']==job['payload'].get('contract') and pipeline.digest(core['engine_contract'])==key
        except (OSError,ValueError,KeyError) as e:checks['unavailable']=str(e)
        valid=all(checks.get(k) is True for k in ['source_SHA256_matches','CAS_matches','contract_matches'])
        rows.append(dict(key=key,current_job_state=job['state'],current_job_status=(job['result'] or {}).get('status'),retained_core_SHA256=sha(path),checks=checks,retained_core_identity_valid=valid,divisions=core.get('divisions',0),division_discoveries=core.get('division_discoveries',0),permutation_discoveries=core.get('permutation_discoveries',0),all_entries_certified=core.get('all_entries_certified',False)))
    valid=[r for r in rows if r['retained_core_identity_valid']]
    report=dict(status='CORE_EVIDENCE_AND_LATEST_DISPOSITION_SEPARATED',verifier_SHA256=sha(__file__),database_SHA256=sha(folder/'pipeline.sqlite'),pipeline_summary_SHA256=sha(folder/'pipeline-progress.json'),retained_core_records=len(rows),identity_verified_records=len(valid),verified_aggregate={k:sum(r[k] for r in valid) for k in ['divisions','division_discoveries','permutation_discoveries']},latest_status_counts=dict(collections.Counter(r['current_job_status'] for r in rows)),rows=rows,includes_inherited_results=True,model_currentness_or_integration_certified=False,scope='Identity and retention audit only. A later SSA timeout can replace jobs.result without deleting the independently stored core result. Counts in pipeline-progress are latest dispositions, not monotonic cumulative discoveries.')
    target=folder/args.name;assert not target.exists();target.write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='rows'},indent=2))

if __name__=='__main__':main()
