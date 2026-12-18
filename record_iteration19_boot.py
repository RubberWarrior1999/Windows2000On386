"""Bind completed offline validation and an observed v19 boot to saved reports."""
from pathlib import Path
from datetime import datetime, timezone
import json, sys
from verify_driver_matrix_gate import verify
R=Path(__file__).resolve().parent
label=sys.argv[1]
screen=sys.argv[2]
capture=json.loads((R/'reports'/label/'capture.json').read_text())
runtime=json.loads((R/'reports'/label/'runtime-v19.json').read_text())
assert runtime['v19_resident_shim_verified'] and runtime['animation_patch_resident_verified']
groups={}
for group in ['shim','cr4','cow','interlocked','shlwapi','animation','user']:
    rows=json.loads((R/f'reports/iteration19-{group}-tests.json').read_text())
    assert all(row['passed'] for row in rows)
    groups[group]=sum(row['cases'] for row in rows)
matrix=verify(19)
groups['drivers']=sum(row['cases'] for row in matrix['kernels'])
indirect=json.loads((R/'reports/iteration19-indirect-native-trap-tests.json').read_text())
assert indirect['status']=='PASS'
groups['indirect-native-trap']=indirect['cases']
sfc=json.loads((R/'reports/iteration19-sfc-policy-tests.json').read_text())
calls=json.loads((R/'reports/iteration19-sfc-callsites-tests.json').read_text())
assert sfc['status']==calls['status']=='PASS'
groups.update(sfc_policy=sfc['cases'],sha256_vectors=len(sfc['sha_vectors']),sfc_relocated_callsites=calls['cases'])
iso=json.loads((R/'reports/iteration19-iso.json').read_text())
observation=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=19,pid=capture['pid'],
                 screen=screen,ram_capture=str(R/'reports'/label),runtime=runtime,
                 installation_complete=False,read_only=True)
with (R/'reports/v19-scheduled-watch.jsonl').open('a',encoding='utf-8') as stream:
    stream.write(json.dumps(observation)+'\n')
vm_path=R/'reports/iteration19-vm.json'
vm=json.loads(vm_path.read_text())
vm.update(pid=capture['pid'],window_title='Windows 2000 - Am386DX40 - v19 - 86Box 5.2 [build 8000]',
          resident_shim_verified=True,boot_observed=True,last_screen=screen,
          runtime_report=str(R/'reports'/label/'runtime-v19.json'))
vm_path.write_text(json.dumps(vm,indent=2)+'\n')
summary=dict(utc=observation['utc'],iteration=19,iso=iso['output_iso'],iso_sha256=iso['output_iso_sha256'],
             bytes=iso['bytes'],offline_tests_passed=True,test_cases=sum(groups.values()),
             test_case_groups=groups,driver_matrix=matrix,
             fix='Search live driver module list first, then boot list on a module miss; exact identity and byte guards retained.',
             preserved_installation=True,source_v18_unchanged=True,resident_shim_verified=True,
             last_observation=observation,installation_complete=False,
             launch_shortcut=str(R/'vm/windows2000-386-v19/Iniciar Windows 2000 v19.lnk'))
(R/'reports/iteration19-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(dict(test_cases=summary['test_cases'],pid=capture['pid'],screen=screen,stats=runtime['stats'],bugcheck=runtime['bugcheck']),indent=2))
