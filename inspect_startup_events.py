"""Find named startup events in saved RAM, validating their object type/header."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent;label=sys.argv[1];g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
ram=g['ram'];rd=g['read'];uv=g['uv'];u=lambda p:struct.unpack_from('<I',ram,p)[0]
eventtype=uv(g['ex']['ExEventObjectType']);rows=[]
for name in ['SC_AutoStartComplete','LSA_RPC_SERVER_ACTIVE','SECURITY_SERVICES_STARTED']:
 raw=name.encode('utf-16le');offsets=[];at=0
 while True:
  at=ram.find(raw,at)
  if at<0:break
  offsets.append(at);at+=2
 vas=set()
 for physical in offsets:
  for di in range(512,1024):
   de=u(0x30000+di*4)
   if de&1==0 or de&128 or (de&~4095)+4096>len(ram):continue
   for ti,te in enumerate(struct.unpack_from('<1024I',ram,de&~4095)):
    if (te&1 or (te&0xc01)==0x800) and te&~4095==physical&~4095:vas.add((di<<22)|(ti<<12)|(physical&4095))
 for va in vas:
  at=0;needle=struct.pack('<I',va)
  while True:
   at=ram.find(needle,at)
   if at<0:break
   ni=at-8;at+=4
   if ni<0 or ram[ni+4:ni+6]!=struct.pack('<H',len(raw)):continue
   for delta in range(0x10,0x100,8):
    h=ni+delta
    if h+0x28>len(ram) or ram[h+0xc]!=delta or u(h+8)!=eventtype:continue
    body=h+0x18
    if ram[body] in (0,1) and u(body+4) in (0,1):rows.append({'name':name,'object_physical':hex(body),'type':ram[body],'signal_state':u(body+4),'name_buffer_va':hex(va)})
out=R/'reports'/label/'startup-events.json';out.write_text(json.dumps(rows,indent=2));print(json.dumps(rows,indent=2))
