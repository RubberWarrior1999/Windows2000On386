"""Offline fatal-system-process and first-native-trap evidence from paused v19."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent
label=sys.argv[1];out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
source=(R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v19/ntoskrnl.exe')
exec(compile(source,'v19-memory-helper','exec'),g)
read,u,ram=g['read'],g['uv'],g['ram']
m=json.loads((R/'installer-v19/ntoskrnl.exe.manifest.json').read_text())
stats=dict(zip(m['stats_fields'],struct.unpack_from('<12I',ram,0x400000+m['stats_rva'])))
bc=list(struct.unpack_from('<5I',ram,0x4810a0))
report=dict(bugcheck=[hex(x) for x in bc],stats={k:hex(v) for k,v in stats.items()},read_only=True)
for key,ptr in [('fatal_message',bc[1]),('first_native_frame',stats['first_native_frame'])]:
    try:
        b=read(ptr,256)
        if key=='fatal_message':
            report[key]=dict(address=hex(ptr),text=b.split(b'\0',1)[0].decode('ascii',errors='replace'))
        else:
            report[key]=dict(address=hex(ptr),raw=b.hex())
    except Exception as e:report[key]=dict(address=hex(ptr),error=str(e))
modules=[];head=0x804815c0;at=u(head);seen=set()
while at!=head and at not in seen and len(seen)<512:
    seen.add(at);base=u(at+0x18);size=u(at+0x20);length=int.from_bytes(read(at+0x2c,2),'little');name=read(u(at+0x30),length).decode('utf-16le')
    modules.append(dict(name=name,base=hex(base),size=hex(size),checksum=hex(u(at+0x40))))
    at=u(at)
report['modules']=modules
fault=stats['first_native_eip']
report['first_native_instruction']=dict(address=hex(fault),module=[x for x in modules if int(x['base'],16)<=fault<int(x['base'],16)+int(x['size'],16)])
try:
    b=read(fault,24)
    report['first_native_instruction']['bytes']=b.hex()
    report['first_native_instruction']['instructions']=[dict(address=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in g['md'].disasm(b,fault)]
except Exception as e:report['first_native_instruction']['error']=str(e)
(out/'fatal-diagnosis.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k not in ['modules','first_native_frame']},indent=2))
