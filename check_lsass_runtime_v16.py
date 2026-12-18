"""Check actual v11 bytes, process liveness, waits and shim counters offline."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;label=sys.argv[1];out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v16/ntoskrnl.exe'),'helper','exec'),g)
read=g['read'];u=g['uv'];ram=g['ram']
m=json.loads((R/'installer-v16/ntoskrnl.exe.manifest.json').read_text());a=0x400000+m['shim_rva']
assert ram[a:a+m['shim_size']]==(R/'installer-v16/ntoskrnl.exe.shim.bin').read_bytes()
report={'capture':label,'read_only':True,'v16_resident_shim_verified':True,'processes':[],'stats':dict(zip(m['stats_fields'],struct.unpack_from('<12I',ram,0x400000+m['stats_rva']))),'bugcheck':list(struct.unpack_from('<5I',ram,0x4810a0))}
ep=u(g['ex']['PsInitialSystemProcess']);head=ep+0xa0;node=head;seen=set()
while node not in seen:
 seen.add(node);ep=node-0xa0
 if read(ep,1)!=b'\x03':break
 name=read(ep+0x1fc,16).split(b'\0')[0].decode();row={'name':name,'pid':u(ep+0x9c),'eprocess':hex(ep),'pd':hex(u(ep+0x18)),'signal_state':u(ep+4),'exit_status':hex(u(ep+0x6c))}
 if name in ['lsass.exe','services.exe','setup.exe']:
  thhead=ep+0x50;at=u(thhead);thseen=set();threads=[]
  while at!=thhead and at not in thseen:
   thseen.add(at);th=at-0x1a4;assert read(th,1)==b'\x06' and u(th+0x44)==ep
   tr={'thread':hex(th),'state':read(th+0x2d,1)[0]};wb=u(th+0x58)
   if tr['state']==5 and wb:
    try:
     obj=u(wb+0xc);tr.update(wait_object=hex(obj),object_type=read(obj,1)[0],signal_state=u(obj+4))
     header=obj-0x18;off=read(header+0xc,1)[0]
     if off:
      ni=header-off;length=int.from_bytes(read(ni+4,2),'little')
      if 0<length<512:tr['event_name']=read(u(ni+8),length).decode('utf-16le')
    except (AssertionError,struct.error,UnicodeError):pass
   threads.append(tr);at=u(at)
  row['threads']=threads
 report['processes'].append(row);node=u(node)
report['lsass_alive']=any(p['name']=='lsass.exe' and p['signal_state']==0 and p['exit_status']=='0x103' for p in report['processes'])
(out/'runtime-v16.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

