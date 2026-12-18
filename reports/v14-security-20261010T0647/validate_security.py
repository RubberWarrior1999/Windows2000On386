from pathlib import Path
import sys,json,struct,hashlib
R=Path(__file__).resolve().parents[2];O=Path(__file__).resolve().parent
sys.path[:0]=[str(R),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile,build_kernel_386 as builder
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
builder.ITERATION=14;p=pefile.PE(str(R/'expanded/v14-stage/esent.dll'));md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
ip=0x701d0f4d;rva=ip-p.OPTIONAL_HEADER.ImageBase
result={'ip':hex(ip),'rva':hex(rva),'file_sha256':hashlib.sha256((R/'expanded/v14-stage/esent.dll').read_bytes()).hexdigest(),'directories_at_fault':[{'index':j,'rva':hex(d.VirtualAddress),'size':hex(d.Size)} for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if d.VirtualAddress<=rva<d.VirtualAddress+d.Size],'linear_disassembly':[]}
for sec in p.sections:
 if sec.VirtualAddress<=rva<sec.VirtualAddress+max(sec.Misc_VirtualSize,sec.SizeOfRawData):
  for i in md.disasm(sec.get_data(),sec.VirtualAddress):
   if abs(i.address-rva)<24:result['linear_disassembly'].append({'rva':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str})
items,rejected=builder.collect(p,True);result['collected_fault']=[x for x in items if x['rva']==rva];result['rejected_fault']=[x for x in rejected if x['rva']==rva]
search=json.loads((O/'exception-context-search.json').read_text());old=next(x for x in search if x['capture']=='v14-user-check-20261010T0455');ram=(R/'reports'/old['capture']/'guest-ram.bin').read_bytes()
def u(a):return struct.unpack_from('<I',ram,a)[0]
result['record_mappings']=[]
for pr in old['processes']:
 pd=int(pr['pd'],16)
 for di in range(512):
  d=u(pd+di*4)
  if not d&1 or d&128:continue
  pt=d&~4095
  if pt+4096>len(ram):continue
  for ti in range(1024):
   t=u(pt+ti*4)
   if (t&1 or (t&0xc01)==0x800) and (t&~4095)==0x75f000:
    v=(di<<22)|(ti<<12)|0xcd4
    result['record_mappings'].append({'process':pr['name'],'va':hex(v),'in_thread_stack':[x for x in pr['threads'] if int(x['stack_limit'],16)<=v<int(x['stack_base'],16)]})
result['contexts']=[];a=0
while True:
 a=ram.find(struct.pack('<I',ip),a)
 if a<0:break
 start=a-0xb8
 if start>=0 and start+0xcc<=len(ram):
  flags=u(start);cs=u(start+0xbc);ss=u(start+0xc8)
  if flags&0x10000 and flags&~0x1003f==0 and cs==0x1b and ss==0x23:
   result['contexts'].append({'physical':hex(start),'flags':hex(flags),'registers':{name:hex(u(start+off)) for name,off in [('edi',0x9c),('esi',0xa0),('ebx',0xa4),('edx',0xa8),('ecx',0xac),('eax',0xb0),('ebp',0xb4),('eip',0xb8),('cs',0xbc),('eflags',0xc0),('esp',0xc4),('ss',0xc8)]}})
 a+=1
result['record_surrounding_hex']=ram[0x75fcd4-48:0x75fcd4+128].hex()
def rd(v,n,pd):
 out=b''
 while n:
  d=u(pd+4*(v>>22));assert d&1 and not d&128
  t=u((d&~4095)+4*((v>>12)&1023));assert t&1 or (t&0xc01)==0x800
  k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
  out+=ram[a:a+k];v+=k;n-=k
 return out
pr=next(x for x in old['processes'] if x['name']=='services.exe');pd=int(pr['pd'],16)
try:result['historical_resident_fault_bytes']=rd(ip,4,pd).hex()
except (AssertionError,struct.error):result['historical_resident_fault_bytes']='not mapped/resident'
mods=pr['modules']+[{'name':'ESENT.dll (file preferred range; unloaded in PEB list)','base':0x70170000,'size':0x11a000}]
result['historical_frame_chain']=[];fp=0x52efd4
for _ in range(20):
 try:
  nxt=int.from_bytes(rd(fp,4,pd),'little');ret=int.from_bytes(rd(fp+4,4,pd),'little')
  owner=next(({'name':m['name'],'rva':hex(ret-m['base'])} for m in mods if m['base']<=ret<m['base']+m['size']),None)
  result['historical_frame_chain'].append({'ebp':hex(fp),'return':hex(ret),'owner':owner})
  if nxt<=fp or nxt-fp>0x10000:break
  fp=nxt
 except (AssertionError,struct.error):break
audit=json.loads((R/'reports/iteration14-site-validation.json').read_text())
result['validation_filter_exclusion']=[dict(source=x['source'],unresolved_site=i) for x in audit for i in x['unresolved'] if x['source']=='v14-stage/esent.dll' and i['rva']==rva]
(O/'security-validation.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result,indent=2))
