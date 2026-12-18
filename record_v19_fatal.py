"""Record verified original-v19 fatal boot evidence without guest mutation."""
from pathlib import Path
import datetime,json
R=Path(__file__).resolve().parent
reports=R/'reports'
capture='v19-paused-fatal-20261013T1238Z'
runtime=json.loads((reports/capture/'runtime-v19.json').read_text())
terminated=json.loads((reports/capture/'terminated-processes.json').read_text())
win=next(x for x in terminated['candidates'] if x['name']=='winlogon.exe')
assert runtime['bugcheck']==[0xc000021a,0xe1871868,0x80,0,0]
assert win['exit_status']=='0x80' and win['signal_state']==1
row=dict(utc='2026-10-13T12:37:17.014946+00:00',iteration=19,pid=6572,
 screen='BSOD; VM pausada por el usuario',bugcheck=[hex(x) for x in runtime['bugcheck']],
 terminated_process=dict(name='winlogon.exe',pid=win['pid'],exit_status=win['exit_status']),
 cause='El proceso Winlogon terminó; la excepción que causó su salida aún no está identificada.',
 first_native_trap='KSecDD.sys RVA 0xACA1 CPUID; ese mismo sitio se observó en v17 con Winlogon vivo.',
 ram_capture=str((reports/capture).resolve()),read_only=True,paused_by_user=True,
 installation_complete=False)
history=reports/'v19-scheduled-watch.jsonl'
existing=history.read_text()
if 'v19-paused-fatal-20261013T1238Z' not in existing:
 with history.open('a',encoding='utf-8') as f:f.write(json.dumps(row,ensure_ascii=False)+'\n')
summary=reports/'iteration19-summary.json';data=json.loads(summary.read_text())
data['last_observation']=row
data['last_verified_failure']=row
data['installation_complete']=False
summary.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
vm=reports/'iteration19-vm.json';data=json.loads(vm.read_text())
data['boot_observed']=True
data['last_verified_failure']=row
data['installation_complete']=False
vm.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
print(json.dumps(dict(recorded=True,bugcheck=row['bugcheck'],process=win['name'],paused=True)))
