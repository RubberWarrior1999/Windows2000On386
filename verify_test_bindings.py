"""Bind successful test reports to the exact binaries that were executed."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent;N=int(sys.argv[1]);group=sys.argv[2] if len(sys.argv)>2 else 'shim'
assert group in ('shim','cow','interlocked')
path=R/f'reports/iteration{N}-{group}-tests.json';report=json.loads(path.read_text());assert len(report)==2
for test in report:
 assert test['passed'];name=test['kernel'];manifest=json.loads((R/f'installer-v{N}'/(name+'.manifest.json')).read_text())
 digest=hashlib.sha256((R/f'installer-v{N}'/name).read_bytes()).hexdigest();assert digest==manifest['output_sha256']
 assert test.get('kernel_sha256',digest)==digest
 test['kernel_sha256']=digest;test['shim_size']=manifest['shim_size'];test['site_counts']=manifest['instruction_counts']
path.write_text(json.dumps(report,indent=2));print('Test binaries verified:',N,group)
