"""Derive v17 from exact v16 kernels: boot-animation timer 50 -> 200 ms."""
from pathlib import Path
import sys,json,hashlib,struct,shutil
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
OUT=R/'installer-v17';assert not OUT.exists();OUT.mkdir()
expected={'ntoskrnl.exe':'a2f5d5d66d7d6c09a592fbaddc61a526499dbaa817c79605b3f7a8eb66394b17',
 'ntkrnlmp.exe':'e697a078f2b8b90f9f01612885efddf6cbb27a80b83f6f7b4a0e39dde006bd1f'}
rows=[]
for name,digest in expected.items():
 source=R/'installer-v16'/name;data=source.read_bytes();assert hashlib.sha256(data).hexdigest()==digest
 m=json.loads(source.with_name(name+'.manifest.json').read_text());p=pefile.PE(data=data)
 target=next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeSetTimerEx')
 pattern=bytes.fromhex('b820a107006a32515056e8');hits=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  raw=sec.get_data();start=0
  while (i:=raw.find(pattern,start))>=0:
   site=sec.VirtualAddress+i+10;disp=struct.unpack('<i',p.get_data(site+1,4))[0]
   if site+5+disp==target:hits.append(site)
   start=i+1
 assert len(hits)==1,hits
 site=hits[0];thunk=(m['shim_rva']+m['shim_size']+31)&~15
 assert thunk+13<m['stats_rva'] and p.get_data(thunk,13)==bytes(13)
 # CALL has already pushed the original return address. Change only Period,
 # then tail-jump to the same KeSetTimerEx. No registers or flags are altered.
 code=bytes.fromhex('c7442410c8000000')+b'\xe9'+struct.pack('<i',target-(thunk+13))
 original=p.get_data(site,5);hook=b'\xe8'+struct.pack('<i',thunk-site-5)
 changed=bytearray(data);off=p.get_offset_from_rva(site);at=p.get_offset_from_rva(thunk)
 changed[off:off+5]=hook;changed[at:at+13]=code
 q=pefile.PE(data=bytes(changed));checkoff=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
 struct.pack_into('<I',changed,checkoff,q.generate_checksum());q=pefile.PE(data=bytes(changed));assert q.verify_checksum()
 allowed=[(off,off+5),(at,at+13),(checkoff,checkoff+4)]
 assert all(any(a<=i<b for a,b in allowed) for i,(x,y) in enumerate(zip(data,changed)) if x!=y)
 assert q.get_data(m['shim_rva'],m['shim_size'])==p.get_data(m['shim_rva'],m['shim_size'])
 assert q.get_data(m['relocation_rva'],len(data)-p.get_offset_from_rva(m['relocation_rva']))==p.get_data(m['relocation_rva'],len(data)-p.get_offset_from_rva(m['relocation_rva']))
 patch=dict(period_before_ms=50,period_after_ms=200,call_rva=site,original_call=original.hex(),patched_call=hook.hex(),
  thunk_rva=thunk,thunk_bytes=code.hex(),target_rva=target,original_kernel_sha256=digest,
  original_shim_bytes_preserved=True,original_relocations_preserved=True,only_call_thunk_checksum_changed=True)
 m.update(output_sha256=hashlib.sha256(changed).hexdigest(),iteration=17,boot_animation_patch=patch)
 (OUT/name).write_bytes(changed);(OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2))
 for suffix in ['.shim.bin','.shim.asm']:shutil.copy2(source.with_name(name+suffix),OUT/(name+suffix))
 rows.append(dict(kernel=name,output_sha256=m['output_sha256'],**patch))
report=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=17,changes=rows,vm_modified=False,iso_created=False)
(R/'reports/iteration17-animation-build.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
