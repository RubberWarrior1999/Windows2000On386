"""Run fresh tests against the exact v18 kernels, preserving execution logs."""
from pathlib import Path
import sys,subprocess,datetime,json
R=Path(__file__).resolve().parent;out=R/'reports/iteration18-test-execution';out.mkdir(exist_ok=False)
rows=[]
for filename in ['test_kernel_386.py','test_cr4_diagnostics.py','test_cow_v10.py','test_interlocked_v10.py','test_shlwapi_v14.py','test_indirect_native_trap.py']:
 start=datetime.datetime.now(datetime.timezone.utc).isoformat();print('Running',filename,flush=True)
 with (out/(filename+'.log')).open('x',encoding='utf-8') as log:
  cp=subprocess.run([sys.executable,str(R/filename),'--iteration=18'],cwd=R,stdout=log,stderr=subprocess.STDOUT)
 row=dict(test=filename,utc=start,returncode=cp.returncode,log=str(out/(filename+'.log')));rows.append(row)
 (out/'regressions.json').write_text(json.dumps(rows,indent=2))
 if cp.returncode:
  print((out/(filename+'.log')).read_text()[-6000:],flush=True);raise SystemExit(cp.returncode)
 if filename in ['test_kernel_386.py','test_cow_v10.py','test_interlocked_v10.py']:
  group={'test_kernel_386.py':'shim','test_cow_v10.py':'cow','test_interlocked_v10.py':'interlocked'}[filename]
  subprocess.run([sys.executable,str(R/'verify_test_bindings.py'),'18',group],cwd=R,check=True)
 print('Passed',filename,flush=True)
