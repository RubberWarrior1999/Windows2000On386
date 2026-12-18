"""Read LSASS heap policy from a saved guest RAM capture, without mutation."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;label=sys.argv[1];g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
read=g['read'];uv=g['uv'];ep=uv(g['ex']['PsInitialSystemProcess']);head=ep+0xa0;node=head;seen=set();rows=[]
while node not in seen:
 seen.add(node);ep=node-0xa0
 if read(ep,1)!=b'\x03':break
 name=read(ep+0x1fc,16).split(b'\0')[0].decode()
 if name=='lsass.exe':
  pd=uv(ep+0x18);u=lambda a:uv(a,pd);rd=lambda a,n:read(a,n,pd)
  peb=uv(ep+0x1b0);heap=u(peb+0x18);ldr=u(peb+0xc);mh=ldr+0xc;mn=u(mh);modules={}
  while mn!=mh:
   length=int.from_bytes(rd(mn+0x2c,2),'little');n=rd(u(mn+0x30),length).decode('utf-16le').lower();modules[n]=u(mn+0x18);mn=u(mn)
   if n=='lsasrv.dll':break
  row={'pid':uv(ep+0x9c),'eprocess':hex(ep),'exit_status':hex(uv(ep+0x6c)),'signal_state':uv(ep+4),'peb':hex(peb),'heap':hex(heap),'frontend_type':rd(heap+0x586,1)[0],'frontend_pointer':hex(u(heap+0x580)),'cx8_feature_advertised':rd(0x7ffe0276,1)[0],'lsasrv_base':hex(modules['lsasrv.dll']),'lsasrv_policy':hex(u(modules['lsasrv.dll']+0x72e28))}
  row['lfh_enabled']=row['frontend_type']==2;row['lsasrv_requests_lfh']=bool(int(row['lsasrv_policy'],16)&0x20);rows.append(row)
 node=uv(node)
report={'capture':label,'read_only':True,'processes':rows};(R/'reports'/label/'lsass-heap.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
