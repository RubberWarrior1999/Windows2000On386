"""Validate the private patched guest hive with the host's native registry reader."""
from pathlib import Path
import ctypes as C,ctypes.wintypes as T,shutil,winreg,json
R=Path(__file__).resolve().parent;W=R/'installer-v21'
report=json.loads((R/'reports/iteration21-summary.json').read_text())
f=C.WinDLL('advapi32',use_last_error=True).RegLoadAppKeyW
f.argtypes=[T.LPCWSTR,C.POINTER(T.HKEY),T.DWORD,T.DWORD,T.DWORD];f.restype=T.LONG
from datetime import datetime,timezone
results={};checked=0;plan=json.loads((W/'registry-plan.json').read_text())
for name in ['before','patched']:
 copy=W/('SYSTEM.native-'+name+'-'+datetime.now(timezone.utc).strftime('%H%M%S%f'));shutil.copy2(W/('SYSTEM.'+name),copy)
 handle=T.HKEY();result=f(str(copy),C.byref(handle),winreg.KEY_READ,1,0);results[name]=result
 if result==0:
  root=winreg.HKEYType(handle.value)
  try:
   if name=='patched':
    for x in plan['changes']:
     with winreg.OpenKey(root,x['key'],0,winreg.KEY_READ) as key:value,kind=winreg.QueryValueEx(key,x['name'])
     assert value==x['value'] and kind==x['type'],x;checked+=1
  finally:root.Close()
assert not (results['before']==0 and results['patched']!=0),results
out=dict(status='PASS' if results['patched']==0 else 'INCONCLUSIVE',native_RegLoadAppKey_passed=results['patched']==0,private_process_hive=True,host_registry_not_modified=True,values_verified=checked,error_codes=results,note='The host reader also rejects the unmodified Windows 2000 hive; this test cannot assess a patch regression when both fail.')
(Path(report['report_dir'])/'native-hive-validation.json').write_text(json.dumps(out,indent=2)+'\n')
report['native_hive_validation']=out
for p in [R/'reports/iteration21-summary.json',Path(report['report_dir'])/'report.json']:p.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(out))
