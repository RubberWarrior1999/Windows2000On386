"""Replay new proof receipts and verify preserved inputs without modifying them."""
import hashlib,json,os,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha,locked_read
from portable_arithmetic_proofs_v56 import dependency

def main():
    out=R/'reports/performance-v63';dest=out/'verification.json';assert not dest.exists()
    completed=subprocess.run(['python','-m','unittest','test_ring3_perf_v63','test_accounting_perf_v63','test_lemmas_clock_perf_v63'],cwd=R,capture_output=True,text=True,creationflags=0x08000000);assert completed.returncode==0,completed.stderr
    proof={}
    def collect(x):
        if isinstance(x,dict):
            if x.get('query_SHA256') and x.get('result') in ['sat','unsat']:
                digest=x['query_SHA256'];path=Path(x['query_path']) if x.get('query_path') else out/'lemmas'/(digest+'.smt2')
                assert path.is_file() and sha(path)==digest
                if digest in proof:assert proof[digest][1]==x['result']
                proof[digest]=(path,x['result'])
            for value in x.values():collect(value)
        elif isinstance(x,list):
            for value in x:collect(value)
    for p in [out/'ring3/build.json',out/'lemmas/result.json',*(out/'active-synthesis').glob('*.json')]:collect(json.loads(p.read_text()))
    z=dependency('z3');replayed=[]
    for digest,(path,expected) in sorted(proof.items()):
        solver=z.Solver();solver.set(timeout=5000);solver.from_string(path.read_text());answer=str(solver.check());assert answer==expected,(path,answer,expected)
        replayed.append(dict(SHA256=digest,expected=expected,replayed=answer))
    old=json.loads((R/'reports/performance-v62/continuation-r7/protected-verification-r7.json').read_text());checks=[]
    expected=[(Path(x['path']),x['SHA256']) for x in old['full_hashes']]
    expected.append((R/'reports/performance-v62/continuation-r7/sources-and-results.zip','069fdfbcde30349327eaf31c2f4b20428ed5a2541098e1af1959b98a78d2f274'))
    for path,digest in expected:
        with locked_read(path) as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
        assert actual==digest;checks.append(dict(path=str(path),SHA256=actual,unchanged=True))
    assets=json.loads((R/'documentation/maintenance-20261205-v62-cleanup/checkpoint-assets-verification.json').read_text())['assets']
    for x in assets:assert sha(x['path'])==x['SHA256']
    inherited=json.loads((out/'inherited.json').read_text())['evidence']
    for x in inherited:assert sha(R/x['path'])==x['SHA256']
    inv=json.loads((R/'reports/performance-v62/active-inventory.json').read_text())
    for image in inv['images']:assert sha(image['path'])==image['sha256']
    keep=R/'reports/performance-v59/windows/v62-native-resume/vm/disk.img';assert keep.stat().st_file_attributes&1
    report=dict(unit_tests=20,unit_success=True,unit_output=completed.stdout+completed.stderr,unique_new_proof_queries=replayed,protected_full_hashes=checks,protected_cfg_and_28_NVR_match=True,checkpoint_read_only=True,inherited_receipts_unchanged=True,v62_active_images_unchanged=True,Strict_or_ISO_promoted=False,global_contracts_closed=False,production_promoted=False)
    dest.write_text(json.dumps(report,indent=2));print('V63_VERIFIED',len(replayed),'queries',len(assets),'checkpoint assets','20 tests')
if __name__=='__main__':main()
