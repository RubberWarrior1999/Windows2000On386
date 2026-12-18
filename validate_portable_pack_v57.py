"""Execute the transferred files in their own directory and record exact hashes."""
import hashlib,json,subprocess,sys
from pathlib import Path

def main(folder):
    folder=Path(folder).resolve();provenance=json.loads((folder/'provenance.json').read_text())
    for row in provenance['files']:assert hashlib.sha256((folder/row['filename']).read_bytes()).hexdigest()==row['sha256']
    commands=[['portable_div_xchg_tests_v57.py','--output','validation.json'],['test_portable_division_audit_v57.py','--output','audit-regressions'],
        ['portable_permutation_tests_v57.py','--output','permutation-validation.json'],['test_portable_permutation_audit_v57.py','--output','permutation-audit-regressions']]
    with (folder/'validation-run.log').open('w',encoding='utf-8') as log:
        for command in commands:subprocess.run([sys.executable,*command],cwd=folder,stdout=log,stderr=subprocess.STDOUT,check=True)
    outputs=['validation.json','audit-regressions/tests.json','permutation-validation.json','permutation-audit-regressions/tests.json']
    for name in outputs:assert json.loads((folder/name).read_text(encoding='utf-8'))['status']=='PASS'
    result=dict(status='PASS',project=provenance['project'],files=provenance['files'],validation=[dict(path=str(folder/name),sha256=hashlib.sha256((folder/name).read_bytes()).hexdigest()) for name in outputs],
        source_offsets_imported=False,CPU_costs_imported=False,local_patch_changed=False,integration_approved=False,
        engine_exclusion=json.loads((folder/'validation.json').read_text())['engine_exclusions'])
    (folder/'pack-validation.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print('PORTABLE PACK PASS',provenance['project'],len(provenance['files']),'methods/tests;4 independent validation groups',flush=True)
if __name__=='__main__':main(sys.argv[1])
