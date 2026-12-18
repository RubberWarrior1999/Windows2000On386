from pathlib import Path
import json,datetime
O=Path(__file__).resolve().parent;R=O.parents[1]
prior=R/'reports/v17-msdtc-error-20261012T1121Z/identify_address.py'
prefix=prior.read_text().split('pd=0x13da000;')[0]
exec(compile(prefix,str(__file__),'exec'))
runtime=json.loads((O/'runtime-v17.json').read_text());results=[];address=0x6de8cb45
for p in runtime['processes']:
 if p['name']!='svchost.exe':continue
 try:
  pd=int(p['pd'],16);ep=int(p['eprocess'],16)
  peb=uv(0x30000,ep+0x1b0);ldr=uv(pd,peb+12);head=ldr+12;at=uv(pd,head);loaded=[]
  for _ in range(200):
   if at==head:break
   b=read(pd,at,0x34);base=int.from_bytes(b[0x18:0x1c],'little');size=int.from_bytes(b[0x20:0x24],'little');length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert length<1000
   loaded.append(dict(name=read(pd,buf,length).decode('utf-16le'),base=base,size=size));at=int.from_bytes(b[:4],'little')
  owner=next((m for m in loaded if m['base']<=address<m['base']+m['size']),None)
  item=dict(guest_pid=p['pid'],page_directory=p['pd'],owner=owner)
  if owner:
   f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
   try:data=f.content('/WINNT.1/SYSTEM32/'+owner['name'].upper())
   finally:f.close()
   pe=pefile.PE(data=data);rva=address-owner['base'];raw=pe.get_data(rva,32);live=read(pd,address,32)
   md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
   item.update(rva=hex(rva),sha256=hashlib.sha256(data).hexdigest(),live_bytes=live.hex(),disk_bytes=raw.hex(),exact_bytes_match=live==raw,
    instructions=[dict(address=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in md.disasm(live,address)])
   (O/owner['name']).write_bytes(data)
  results.append(item)
 except Exception as e:results.append(dict(guest_pid=p['pid'],read_failure=repr(e)))
report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),process='svchost.exe',exception_from_dialog='0xc000001e',address_from_dialog=hex(address),candidates=results,
 exception_register_context_available=False,watson_log_still_prior_dllhost=True,read_only=True,live_nonatomic=True)
(O/'address-identification.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report,indent=2))
snapshot=R/'reports/v17-watch-20261012T120134Z/disk.json'
row=dict(utc=report['utc'],iteration=17,pid=24344,snapshot=str(snapshot),evidence=str(O),phase='Installing Components; svchost.exe Application Error 0xc000001e at 0x6de8cb45',
 visible_bsod=False,guest_input_sent=False,read_only=True,automation_status='PAUSED')
(O/'observation.json').write_text(json.dumps(row,indent=2),encoding='utf-8')
with (R/'reports/v17-scheduled-watch.jsonl').open('a',encoding='utf-8') as h:h.write(json.dumps(row)+'\n')
