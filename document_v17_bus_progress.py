from pathlib import Path
from datetime import datetime,timezone
import json
R=Path(__file__).resolve().parent;out=R/'reports/v17-logibus-confirm-20261012T000244Z'
runtime=json.loads((out/'runtime-v17.json').read_text())
snapshot=R/'reports/v17-watch-20261012T000438Z/disk.json'
disk=json.loads(snapshot.read_text())
assert all(n in [x['name'] for x in runtime['processes']] for n in ['smss.exe','csrss.exe','winlogon.exe'])
assert any(x['path'].endswith('/SETUPACT.LOG') for x in disk['changed_logs'])
obs=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=17,pid=24344,
 phase='Graphical turquoise background; setup log appended GUI mode Setup has started',
 mouse='logibus',snapshot=str(snapshot),capture=str(out/'capture.json'),
 runtime=str(out/'runtime-v17.json'),processes=[x['name'] for x in runtime['processes']],
 serial_stall_bypassed_this_boot=True,serial_mouse_support_fixed=False,
 timer_period_ms=runtime['animation_timer_live_period_ms'],bugcheck=runtime['bugcheck'],
 guest_modified_by_agent=False,installation_complete=False,read_only=True)
(out/'observation.json').write_text(json.dumps(obs,indent=2))
with (R/'reports/v17-scheduled-watch.jsonl').open('a') as f:f.write(json.dumps(obs)+'\n')
p=R/'reports/iteration17-vm.json';v=json.loads(p.read_text());v.update(last_observation=str(out/'observation.json'),last_phase=obs['phase']);p.write_text(json.dumps(v,indent=2)+'\n')
print(json.dumps(obs,indent=2))
