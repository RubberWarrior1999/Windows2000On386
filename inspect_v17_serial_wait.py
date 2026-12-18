"""Read-only serial interrupt analysis from an already captured v17 RAM image."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;label=sys.argv[1];out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
source=(R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v17/ntoskrnl.exe')
exec(compile(source,'helper','exec'),g)
read=g['read'];u=g['uv'];md=g['md'];cap=json.loads((out/'capture.json').read_text())
base=0xfc440000
code={hex(a):[hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in md.disasm(read(a,n),a)] for a,n in [(base+0xb34,512),(base+0x8048,624)]}
esi=int(cap['samples'][-1]['registers']['esi'],16)
fields={hex(off):hex(u(esi+off)) for off in [0x98,0xe8,0xec,0xf0,0xf4,0x104,0x108,0x110,0x114,0x120,0x138,0x174,0x178,0x180]}
fields.update({hex(off):hex(read(esi+off,1)[0]) for off in [0x170,0x171,0x1a0,0x1da]})
stack=[dict(address=hex(a),value=hex(u(a))) for a in range(0x804718a0,0x80471a00,4)]
report=dict(utc=cap['utc'],capture=label,device_extension=hex(esi),
 serial_port_base=fields['0x98'],device_fields=fields,stack=stack,code=code,
 irql=read(0xffdff024,1)[0],animation_position=u(0x8047600c),read_only=True,non_atomic=True)
(out/'serial-wait.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k not in ['stack','code']},indent=2))
