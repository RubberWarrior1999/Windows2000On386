"""Reproducible local validation, with fresh strict-media hashes."""
import hashlib,io,sys,unittest
from pathlib import Path
from active_helpers_v58 import R,read,sha
from atomic_graph_v60 import OUT,put
from helper_closure_v59 import OUT as PREVIOUS

def main():
    shared=R.parent/'superopt-shared-ssa-v58';sys.path.insert(0,str(shared));loader=unittest.TestLoader();suite=unittest.TestSuite()
    for module in ['test_closure_allocation','test_reference_closure','test_helper_dependencies','test_temporary_ssa','test_atomic_v60']:suite.addTests(loader.loadTestsFromName(module))
    stream=io.StringIO();result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite);(OUT/'tests.log').write_text(stream.getvalue())
    put('tests.json',dict(tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),passed=result.wasSuccessful()));assert result.wasSuccessful(),stream.getvalue()
    graph=read(OUT/'dependency-graph.json');summary=read(OUT/'summary.json');ids={n['id'] for n in graph['nodes']};assert all(e['source'] in ids and e['target'] in ids for e in graph['edges'])
    assert len(ids)==len(graph['nodes']) and summary['atomic_entries']==3216
    assert sum(g['union_bytes'] for g in graph['confirmed_SCC_components'])==summary['physical_bytes']['all']
    guards=read(OUT/'actual-signature-matchers.json');assert len(guards['rows'])==381 and all(r['proof']['result']=='unsat' for r in guards['rows'])
    xadd=read(OUT/'XADD-compatible-proposals.json');assert sum(r['purpose']=='atomic_compatibility' for r in xadd['rows'])==2594
    proofs=[r['proof'] for r in guards['rows']]+[r['proof'] for r in xadd['rows'] if r.get('proof')]+read(OUT/'signature-flag-proofs.json')['proofs']
    for proof in proofs:assert sha(Path(proof['query']).read_bytes())==proof['query_sha256']
    allocation=read(OUT/'integer-results.json');assert allocation['selected']==allocation['certified_free_bytes']==0
    for row in allocation['results']:assert row['status']=='sat' and not row['selected'] and sha(Path(row['formula']).read_bytes())==row['formula_sha256']
    media=[]
    for row in read(PREVIOUS/'reference-checks.json')['media']:
        p=Path(row['path']);h=hashlib.sha256()
        with p.open('rb') as f:
            for chunk in iter(lambda:f.read(8*1024*1024),b''):h.update(chunk)
        actual=h.hexdigest();assert actual==row['expected_sha256'],str(p)
        media.append(dict(path=str(p),expected_sha256=row['expected_sha256'],actual_sha256=actual,unchanged=True))
    put('reference-checks.json',dict(media=media,binaries_written=0,ISO_written=0,identity_validation_JMPs_modified=0))
    put('validation.json',dict(passed=True,tests=result.testsRun,active_query_records=len(proofs),UNSAT=sum(p['result']=='unsat' for p in proofs),SAT_counterexamples=sum(p['result']=='sat' for p in proofs),UNKNOWN=sum(p['result']=='unknown' for p in proofs),model_domains=len(allocation['results']),new_integration_certificates=0,strict_media_unchanged=True,scope='Unit regressions, output invariants, query/content integrity and strict media hashes. No boot, stress, full memory-fault or concurrency validation.'))
    print('VALIDATION',result.testsRun,'tests; query records',len(proofs),'; media unchanged',flush=True)

if __name__=='__main__':main()
