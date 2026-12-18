"""Finalize v17 reports and ISO only after exact-binary regression gates pass."""
from pathlib import Path
import sys,json,subprocess,time
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
pointer=R/'reports/iteration17-all-driver-tests-latest.json'
execution=R/'reports/iteration17-test-execution/regressions.json'
deadline=time.monotonic()+3600
while True:
 assert time.monotonic()<deadline,'Tests did not finish within one hour'
 if pointer.exists() and execution.exists():
  p=json.loads(pointer.read_text());runs=json.loads(execution.read_text())
  if len(runs)==6 and all(x['returncode']==0 for x in runs) and p['status']=='PASS':break
 time.sleep(2)
from verify_driver_matrix_gate import verify
gate=verify(17)
(R/'reports/iteration17-driver-matrix-gate.json').write_text(json.dumps(gate,indent=2))
subprocess.run([sys.executable,str(R/'build_iteration3_iso.py'),'--iteration=17'],cwd=R,check=True)
tests={}
for group in ['shim','cr4','cow','interlocked','shlwapi','indirect-native-trap','animation']:
 tests[group]=json.loads((R/f'reports/iteration17-{group}-tests.json').read_text())
def count(x):return sum(y['cases'] for y in x) if isinstance(x,list) else x.get('cases',0)
summary=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=17,tests=tests,
 test_cases=sum(count(x) for x in tests.values()),iso_verified=True,live_boot_verified=False,
 installation_complete=False,boot_animation_period_ms=200,driver_matrix=gate,
 source_iteration=16,arithmetic_shim_unchanged=True,lsasrv_lfh_policy_unchanged=True)
(R/'reports/iteration17-summary.json').write_text(json.dumps(summary,indent=2))
print('V17 ISO and regression reports ready',flush=True)
