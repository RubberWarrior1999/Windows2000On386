"""Replays source-bound math receipts and the inherited safety regressions."""
import hashlib,io,json,unittest,uuid
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
from search_priority_perf_v62 import install
OUT=R/'reports/performance-v62';e.OUT=OUT
def main():
    install()
    stream=io.StringIO();names=['test_synth_x86_perf_v61','test_forward_roll_v60','test_corpus_retention_v60','test_semantic_cache_perf_v62','test_exact_encoding_perf_v62'];suite=unittest.defaultTestLoader.loadTestsFromNames(names);answer=unittest.TextTestRunner(stream=stream,verbosity=1).run(suite)
    folder=OUT/'verification-attempts';folder.mkdir(exist_ok=True);(folder/(uuid.uuid4().hex+'.json')).write_text(json.dumps(dict(tests=answer.testsRun,passed=answer.wasSuccessful(),output=stream.getvalue(),failure_tests=[t.id() for t,_ in answer.failures],error_tests=[t.id() for t,_ in answer.errors],scope='Discovery regression has a four-second wall budget; failure to discover is not a SAT counterexample or SMT proof.'),indent=2));assert answer.wasSuccessful(),stream.getvalue();references={}
    def collect(v):
        if isinstance(v,dict):
            if v.get('query_SHA256') and v.get('result') in ['sat','unsat']:references.setdefault(v['query_SHA256'],set()).add(v['result'])
            for child in v.values():collect(child)
        elif isinstance(v,list):
            for child in v:collect(child)
    for p in [OUT/'pilots/audit.json',OUT/'exact-encoding.json',OUT/'kernel32-pilot/eight-byte-proof.json',*(OUT/'active-synthesis').glob('*.json'),*(OUT/'priority-pilots').glob('*.json')]:collect(json.loads(p.read_text()))
    rows=[]
    for digest,expected in sorted(references.items()):
        p=OUT/'proofs-canonical'/(digest+'.smt2');assert sha(p)==digest;q=e.z.Solver();q.set(timeout=10000);q.from_string(p.read_text());actual=str(q.check());assert expected=={actual};rows.append(dict(query_SHA256=digest,expected=actual,replayed=True))
    lemma=json.loads((OUT/'lemmas/result.json').read_text())
    for row in lemma['queries']:
        p=OUT/'lemmas'/(row['query_SHA256']+'.smt2');assert sha(p)==row['query_SHA256'];q=e.z.Solver();q.set(timeout=10000);q.from_string(p.read_text());assert str(q.check())==row['result']
    result=dict(unit_tests=answer.testsRun,unit_success=True,unit_output=stream.getvalue(),source_bound_unique_queries=rows,mask_parametric_query_rows_replayed=len(lemma['queries']),math_only=True,global_integration_certified=False,unit_source_SHA256={n:sha(R/(n+'.py')) for n in names},Z3=e.z.get_version_string());(OUT/'verification.json').write_text(json.dumps(result,indent=2));print('VERIFIED',answer.testsRun,'tests;',len(rows),'unique site queries;',len(lemma['queries']),'lemma rows')
if __name__=='__main__':main()
