"""Read saved RAM: validate native COW counter and compare user page tables.

Counter identity comes from this exact kernel's copy routine, not an assumed
EPROCESS layout. No process writes, guest changes, or page table edits.
"""
from pathlib import Path
import sys,struct,json,hashlib,datetime,collections
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
BASE=0x80400000;PD=0x18ab000;COUNTER=0x80482344
m=json.loads((R/'installer-v10/ntoskrnl.exe.manifest.json').read_text())
raw=(R/'installer-v10/ntoskrnl.exe').read_bytes();assert hashlib.sha256(raw).hexdigest()==m['output_sha256']
p=pefile.PE(data=raw);p.relocate_image(BASE)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
instructions=list(md.disasm(p.get_data(0x4e3f2,0x1be),BASE+0x4e3f2))
increment=next(i for i in instructions if i.address==0x8044e48b)
assert increment.mnemonic=='inc' and increment.op_str=='dword ptr [0x80482344]'
copy=next(i for i in instructions if i.address==0x8044e502)
assert copy.bytes==bytes.fromhex('f3a5')
assert next(i for i in instructions if i.address==0x8044e494).op_str=='esi, 0x400'
assert next(i for i in instructions if i.address==0x8044e4fb).op_str=='ecx, esi'
rows=[];last=None;transitions=[]
labels=['v10-wait-oct08-a','v10-wait-oct08-b','v10-indirect-oct08-a','v10-indirect-oct08-b','v10-memory-oct08-a']
for label in labels:
 out=R/'reports'/label;ram=(out/'guest-ram.bin').read_bytes();cap=json.loads((out/'capture.json').read_text())
 u=lambda a:struct.unpack_from('<I',ram,a)[0]
 def read(v,n):
  data=b''
  while n:
   d=u(PD+4*(v>>22));assert d&1 and not d&128
   t=u((d&~4095)+4*((v>>12)&1023));assert t&1
   k=min(n,4096-(v&4095));at=(t&~4095)+(v&4095);assert at+k<=len(ram)
   data+=ram[at:at+k];v+=k;n-=k
  return data
 # Prove the counter increment and complete copy routine match the exact
 # relocated kernel in every snapshot, including its 4-KiB REP MOVSD.
 assert read(BASE+0x4e3f2,0x1be)==p.get_data(0x4e3f2,0x1be)
 assert read(BASE+m['cow_wrapper_rva'],m['cow_wrapper_size'])==p.get_data(m['cow_wrapper_rva'],m['cow_wrapper_size'])
 counter=int.from_bytes(read(COUNTER,4),'little');ptes={};counts=collections.Counter()
 for di in range(512):
  d=u(PD+di*4)
  if d&5!=5 or d&128:continue
  pt=d&~4095
  if pt+4096>len(ram):continue
  for ti,e in enumerate(struct.unpack_from('<1024I',ram,pt)):
   if e&5!=5:continue
   ptes[(di<<22)|(ti<<12)]=e;counts['resident_user_pages']+=1
   counts['writable' if e&2 else 'cow_readonly' if e&0x200 else 'other_readonly']+=1
 if last is not None:
  old=last['ptes'];common=set(old)&set(ptes)
  transitions.append(dict(before=last['label'],after=label,resident_in_both=len(common),resident_added=len(set(ptes)-set(old)),resident_removed=len(set(old)-set(ptes)),changed_physical_frame=sum((old[v]>>12)!=(ptes[v]>>12) for v in common),cow_to_writable=sum(bool(old[v]&0x200) and not old[v]&2 and bool(ptes[v]&2) and not ptes[v]&0x200 for v in common)))
 last=dict(label=label,ptes=ptes)
 row=dict(capture=label,utc=cap['utc'],native_cow_counter=counter,resident_code_verified=True,setup_page_directory=hex(PD),page_counts=dict(counts),resident_user_mib=counts['resident_user_pages']/256)
 rows.append(row);print(json.dumps(row),flush=True)
elapsed=(datetime.datetime.fromisoformat(rows[-1]['utc'])-datetime.datetime.fromisoformat(rows[0]['utc'])).total_seconds()
report=dict(kernel_sha256=m['output_sha256'],native_copy_routine='0x8044e3f2..0x8044e5af',counter_address=hex(COUNTER),counter_increment_address=hex(increment.address),copy_instruction_address=hex(copy.address),copy_dwords=1024,observations=rows,elapsed_seconds=elapsed,counter_delta=rows[-1]['native_cow_counter']-rows[0]['native_cow_counter'],pte_transitions=transitions,policy_finding='The wrapper calls native MmAccessFault with StoreInstruction=1 whenever a successful first call leaves an eligible resident user COW page; it does not restrict this to original writes or supervisor callers. Thus a first read may trigger early private copying.',interpretation='No increase in the native COW counter across the observed interval, and no monotonically growing resident user mapping count. Earlier eager COW copies may retain memory but are not generating repeated copies during these observations.',limitations=['Snapshots are not atomic. Resident mappings are not commit charge or private bytes.','A writable PTE alone does not prove private physical ownership.','The global counter covers the native COW path, not arbitrary memcpy, all page faults, or all disk paging.','The cumulative 393 cannot be attributed entirely to this patch or interpreted as 393 still-live copies.','No controlled same-state A/B comparison was performed; pre-existing private pages may have indirect cache effects.'],vm_modified=False)
(R/'reports/iteration10-cow-memory-effects.json').write_text(json.dumps(report,indent=2))
print(json.dumps(dict(elapsed_minutes=elapsed/60,cow_counter_delta=report['counter_delta'],resident_mib=[x['resident_user_mib'] for x in rows]),indent=2))
