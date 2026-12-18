"""Record validation bound to the exact newly built kernels."""
from pathlib import Path
import json,hashlib,shutil
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
tests={}
for group in ['shim','cr4','cow','interlocked','shlwapi','expansion']:
 rows=json.loads((R/f'reports/iteration16-{group}-tests.json').read_text())
 assert len(rows)==2 and all(x['passed'] for x in rows)
 for row in rows:
  m=json.loads((R/'installer-v16'/(row['kernel']+'.manifest.json')).read_text())
  assert m['output_sha256']==sha(R/'installer-v16'/row['kernel'])
  if 'kernel_sha256' in row:assert row['kernel_sha256']==m['output_sha256']
  row['kernel_sha256']=m['output_sha256']
 tests[group]=rows
native=json.loads((R/'reports/iteration16-indirect-native-trap-tests.json').read_text())
assert native['status']=='PASS' and native['kernel_sha256']==sha(R/'installer-v16/ntoskrnl.exe')
assert any(x['module']=='esent.dll' and x['rva']=='0x60f4d' for x in native['results'])
assert any(x['module']=='afd.sys' and x['rva']=='0x1166d' for x in native['results'])
cat=json.loads((R/'reports/iteration16-validated-catalog.json').read_text())
summary=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=16,new_catalog_images=len(cat),new_catalog_sites=sum(len(m['items']) for m in cat),tests=tests,test_cases=sum(row['cases'] for rows in tests.values() for row in rows)+native['cases'],native_exception_tests=native['cases'],AFD_fault_included=True,ESENT_fault_included=True,ESENT_reviewed_sites=52,AFD_second_fault_included=True,TCPIP_CX8_helper_included=True,relocated_instruction_candidates_excluded=True,driver_dispatch='Balanced RVA tree, exact identity and bytes',lsass_lfh_policy_unchanged=True,prior_v15_preserved=True,iso_verified=False,live_boot_verified=False,installation_complete=False,free_bytes=shutil.disk_usage(R).free,limits=['Unresolved sites retained in catalog review; unsupported forms and alternate HALs were not blindly patched.','User instruction sites require preferred-base mapping and matching bytes.','Only single CPU family 3 and single-page ordinary RAM are emulated; no completion claim from offline tests.'])
p=R/'reports/iteration16-summary.json';assert not p.exists();p.write_text(json.dumps(summary,indent=2));print(json.dumps({k:v for k,v in summary.items() if k!='tests'},indent=2))
