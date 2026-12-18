"""Compare saved boot-animation/DPC state without writing to the guest."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;rows=[]
for label in sys.argv[1:]:
 out=R/'reports'/label;g={'__file__':str(R/'investigate_wait_threads.py')}
 exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v16/ntoskrnl.exe'),'helper','exec'),g)
 rd=g['read'];u=g['uv'];prcb=u(0xffdff020)
 cap=json.loads((out/'capture.json').read_text());runtime_path=out/'runtime-v16.json'
 row=dict(label=label,utc=cap['utc'],monotonic=cap['samples'][0]['monotonic'],
 irql=rd(0xffdff024,1)[0],current_thread=hex(u(prcb+4)),
 dpc_active=u(0xffdff7e0),dpc_queue_depth=u(0xffdff808),
 animation_position=u(0x8047600c),animation_width=u(0x80476000),
 timer_period_ms=u(0x80476040+0x24),timer_dpc=hex(u(0x80476040+0x20)),
 animation_dpc_routine=hex(u(0x80475f60+0xc)),
 tick_count=u(g['ex']['KeTickCount']),
 bootvid_samples=sum(0xfc810000<=int(s['pc'],16)<0xfc813000 for s in cap['samples']),samples=len(cap['samples']))
 if runtime_path.exists():row['runtime']=json.loads(runtime_path.read_text())
 rows.append(row)
report=dict(read_only=True,live_snapshots_nonatomic=True,samples=rows)
destination=R/'reports'/sys.argv[-1]/'bootvid-comparison-corrected.json'
assert not destination.exists(), 'Existing report preserved'
destination.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
