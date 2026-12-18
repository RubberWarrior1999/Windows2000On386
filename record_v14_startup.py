"""Record the authorized v14 restart and readonly boot observations."""
from pathlib import Path
from datetime import datetime, timezone, timedelta
import json, sys
R=Path(__file__).resolve().parent
snapshot=Path(sys.argv[1]).resolve()
assert snapshot.is_relative_to((R/'reports').resolve())
disk=json.loads(snapshot.read_text())
now=datetime.now(timezone.utc)
report_path=R/'reports/iteration14-vm.json'
report=json.loads(report_path.read_text())
report.update(runtime_pid=27988, runtime_start_local='2026-10-08T18:04:54.210473-04:00',
    visible_window_verified=True, left_running=True, current_ui=sys.argv[2],
    first_launch_pid=27956, first_launch_resident_shim_verified=True,
    first_launch_report='v14-launch-hidden-20261008T2203/runtime-v14.json',
    first_launch_replaced_reason='No visible window; relaunched on interactive desktop',
    validation_pending=True)
runtime=R/'reports'/sys.argv[3]/'runtime-v14.json' if len(sys.argv)>3 else None
if runtime and runtime.exists():
    rt=json.loads(runtime.read_text())
    report.update(boot_observed=True, live_v14_resident_shim_verified=rt['v14_resident_shim_verified'],
        runtime_report=str(runtime), validation_pending=False,
        bugcheck_at_observation=rt['bugcheck'], lsass_alive_at_observation=rt['lsass_alive'])
report_path.write_text(json.dumps(report,indent=2)+'\n')
assert now.date().isoformat()=='2026-10-08', 'Fixed EDT offset only valid for this observation date'
row=dict(utc=now.isoformat(), local_time=now.astimezone(timezone(timedelta(hours=-4))).isoformat(),
    snapshot=str(snapshot), pid=27988, ui=sys.argv[2], paused=False,
    changed_log_count=len(disk['changed_logs']), changed_catalogs=disk['changed_catalogs'],
    old_setup_error='v13 exception 0xc000001e at SHLWAPI 0x70aab2dd remains in copied logs',
    new_errors_observed=False, read_only=True, live_snapshot_nonatomic=True,
    conclusion='Authorized v14 restart on preserved v13 clone. No installation completion claimed.',
    runtime_report=str(runtime) if runtime and runtime.exists() else None)
with (R/'reports/v14-scheduled-watch.jsonl').open('a',encoding='utf-8') as f:
    f.write(json.dumps(row)+'\n')
print(json.dumps(dict(saved=True,utc=row['utc'],ui=row['ui'],runtime_report=row['runtime_report'])))
