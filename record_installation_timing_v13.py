"""Summarize observed host wall-clock milestones; does not touch the VM."""
from pathlib import Path
from datetime import datetime,timezone,timedelta
import json
R=Path(__file__).resolve().parent
ny=timezone(timedelta(hours=-4))
start=datetime.fromisoformat('2026-10-08T13:58:04+00:00')
loader=json.loads((R/'reports/v13-boot-a/capture.json').read_text())
graphics=json.loads((R/'reports/v13-verified/capture.json').read_text())
observations=[json.loads(s) for s in (R/'reports/v13-scheduled-watch.jsonl').read_text().splitlines() if s.strip()]
last=observations[-1];lasttime=datetime.fromisoformat(last['utc'])
graphicstime=datetime.fromisoformat(graphics['utc'])
report={
 'scope':'Observed v13 boot of an already copied installation; not a fresh end-to-end install benchmark',
 'host_timezone':'America/New_York (UTC-4 on 2026-10-08)',
 'environment':{'cpu':'Am386DX40, 40 MHz','ram_mib':32,'emulator':'86Box 5.2 build 8000','windows':'Windows 2000 with USP5.1 and the integrated catalog/update list in this ISO','patch':'v13','hardware_cx8':False,'lsass_heap':'classic'},
 'milestones':[
  {'event':'86Box v13 process launched','utc':start.isoformat(),'local':start.astimezone(ny).isoformat(),'evidence':'Get-Process PID 7176 StartTime; this chat recorded 2026-10-08 09:58:04 local'},
  {'event':'NTLDR still booting','utc':loader['utc'],'local':datetime.fromisoformat(loader['utc']).astimezone(ny).isoformat(),'evidence':'v13-boot-a/capture.json and observed Starting Windows screen'},
  {'event':'Graphical Setup Please wait confirmed by this time','utc':graphics['utc'],'local':graphicstime.astimezone(ny).isoformat(),'evidence':'v13-verified capture and corresponding GUI observations; exact first appearance was between observations'},
  {'event':'Latest scheduled observation','utc':last['utc'],'local':lasttime.astimezone(ny).isoformat(),'screen':last['ui'],'catalog_position':last.get('catalog_position'),'evidence':'v13-scheduled-watch.jsonl'}
 ],
 'timings':{
  'boot_to_graphical_setup_upper_bound_seconds':round((graphicstime-start).total_seconds(),2),
  'launch_to_last_observation_seconds':round((lasttime-start).total_seconds(),2),
  'elapsed_since_confirmed_graphical_setup_seconds':round((lasttime-graphicstime).total_seconds(),2),
  'interactive_assistant_first_observed_utc':None,
  'installation_finished_utc':None
 },
 'limitations':[
  'Host wall-clock elapsed time includes brief diagnostic pauses; it is not uninterrupted guest CPU time.',
  'Please wait is already graphical Setup; arrival at the interactive assistant is a separate milestone.',
  'Exact first graphical appearance and interactive-assistant arrival cannot be inferred from a later sample.',
  'This install was carried forward from earlier patched versions; do not attribute previous development or retry time to v13.',
  'Catalog order/count is not full installation percentage, and per-catalog cost varies.',
  'These times apply to this ISO and emulator configuration; they are not established times for all Windows 2000 editions or physical 386 machines.'
 ],
 'installation_complete':False,
 'last_updated_utc':datetime.now(timezone.utc).isoformat()
}
(R/'reports/iteration13-installation-timing.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report['timings'],indent=2))
