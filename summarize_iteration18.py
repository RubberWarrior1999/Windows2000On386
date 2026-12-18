"""Preserve exact final artifact hashes, source snapshots and honest validation scope."""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,shutil
R=Path(__file__).resolve().parent;O=R/'installer-v18'
iso=json.loads((R/'reports/iteration18-iso.json').read_text())
with Path(iso['output_iso']).open('rb') as stream:assert hashlib.file_digest(stream,'sha256').hexdigest()==iso['output_iso_sha256']
tests={};counts={}
for group in ['shim','cr4','cow','interlocked','shlwapi','indirect-native-trap','animation','user']:
 value=json.loads((R/f'reports/iteration18-{group}-tests.json').read_text());tests[group]=value
 counts[group]=sum(x['cases'] for x in value) if isinstance(value,list) else value['cases']
matrix=json.loads((R/'reports/iteration18-driver-matrix-gate.json').read_text());assert matrix['status']=='PASS'
counts['drivers']=sum(k['cases'] for k in matrix['kernels'])
sfc=json.loads((R/'reports/iteration18-sfc-policy-tests.json').read_text());assert sfc['status']=='PASS'
counts['sfc_policy']=sfc['cases'];counts['sha256_vectors']=len(sfc['sha_vectors'])
calls=json.loads((R/'reports/iteration18-sfc-callsites-tests.json').read_text());assert calls['status']=='PASS'
counts['sfc_relocated_callsites']=calls['cases']
source=O/'build-source-snapshot';source.mkdir(exist_ok=False)
names=['build_kernel_386.py','build_iteration3_iso.py','prepare_user_catalog_v18.py','prepare_boot_animation_v18.py','build_sfc_policy_v18.py','rebuild_sp4_cab.py','test_user_sites_v18.py','test_sfc_policy_v18.py','test_sfc_callsites_v18.py','test_sp4_recovery_cab.py','test_kernel_386.py','test_indirect_native_trap.py','verify_driver_matrix_gate.py','account_v18_drivers.py','run_v18_regressions.py','test_boot_animation_v17.py','test_all_driver_sites_v16.py','check_lsass_runtime_v18.py','summarize_iteration18.py']
source_hashes={}
for name in names:
 shutil.copy2(R/name,source/name);source_hashes[name]=hashlib.sha256((source/name).read_bytes()).hexdigest()
summary=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=18,iso=iso['output_iso'],iso_sha256=iso['output_iso_sha256'],bytes=iso['bytes'],
 test_cases=sum(counts.values()),test_case_groups=counts,offline_tests_passed=True,driver_matrix=matrix,new_user_sites=172,txfaux_sites=159,update_variants=3,update_sites=13,
 sp4_cabinet=iso['sp4_recovery_cabinet'],sfc_policy=iso['sfc_compatibility_policy'],source_code_hashes=source_hashes,
 boot_animation_period_ms=200,classic_heap_without_cx8_unchanged=True,vm_modified=False,installation_complete=False,
 live_boot_verified=False,clean_installations_completed=0,production_ready=False,
 limits=['Experimental ISO; no live boot or complete clean installation with v18 performed.',
 'SFC private policy executed offline with modeled Win32 APIs; guest-native WinTrust/loader validation remains pending.',
 'No own Microsoft/WHQL signature, no global WinVerifyTrust override, no global WFP disable.',
 'Preferred-base exact user-module identities only; rebased/generated code and unsupported forms are not universally covered.',
 'Component/trap tests do not emulate complete drivers, hardware or every installer action.'])
(R/'reports/iteration18-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps({k:v for k,v in summary.items() if k not in ['driver_matrix','source_code_hashes','sp4_cabinet']},indent=2))
