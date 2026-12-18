"""Build preserved v21 disk + media. No emulator launch, no source writes."""
from pathlib import Path
from datetime import datetime,timezone
import sys,struct,json,hashlib,math,shutil,uuid,re,subprocess,ctypes,io
R=Path(__file__).resolve().parent;W=R/'installer-v21'
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v19 import stopped,sparse_clone,verify_other_bytes,sha
from prepare_resumed_v18 import replace_existing
import pycdlib
SRC=R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img'
VM=R/'vm/windows2000-386-v21';DST=VM/'windows2000-v21-2gb.img'
ISO_SRC=R.parent/'Windows 2000 - 386 installer v20 experimental.iso'
ISO=R.parent/'Windows 2000 - 386 installer v21 experimental.iso'
OUT=R/'reports'/('v21-input-storage-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
def digest(b):return hashlib.sha256(b).hexdigest()
def registry_snapshot(data):
 h=Hive(data);values={};keys=set()
 def visit(off,path):
  keys.add(path.lower());at=h.cell(off)
  if h.u32(at+0x24):
   ls=h.cell(h.u32(at+0x28))
   for i in range(h.u32(at+0x24)):
    vk=h.cell(h.u32(ls+4*i));length=h.u32(vk+4);n=h.u16(vk+2)
    name=data[vk+0x14:vk+0x14+n].decode('latin1' if h.u16(vk+0x10)&1 else 'utf-16le')
    ptr=vk+8 if length&0x80000000 else h.cell(h.u32(vk+8)) if length else 0
    raw=h.value_data(vk)
    values[(path.lower(),name.lower())]=(h.u32(vk+12),len(raw),digest(raw))
  if h.u32(at+0x14):
   for c in h.index(h.u32(at+0x1c)):visit(c,path+'\\'+h.name(c) if path else h.name(c))
 visit(h.root,'');return keys,values
def validate_hive():
 plan=json.loads((W/'registry-plan.json').read_text());old=(W/'SYSTEM.before').read_bytes();new=(W/'SYSTEM.patched').read_bytes()
 assert digest(old)==plan['source_system_sha256']
 assert struct.unpack_from('<II',old,0x14)==struct.unpack_from('<II',new,0x14), 'Preserve hive format version'
 checksum=0
 for i in range(0,0x1fc,4):checksum^=struct.unpack_from('<I',new,i)[0]
 checksum=1 if checksum==0 else 0xfffffffe if checksum==0xffffffff else checksum
 assert checksum==struct.unpack_from('<I',new,0x1fc)[0]
 a,av=registry_snapshot(old);b,bv=registry_snapshot(new)
 allowed={(x['key'].lower(),x['name'].lower()) for x in plan['changes']}
 assert {k:v for k,v in av.items() if k not in allowed}=={k:v for k,v in bv.items() if k not in allowed},'Unrelated registry value changed'
 assert a<=b,'Existing registry key removed'
 ancestors={x['key'].lower()[:i] for x in plan['changes'] for i in range(len(x['key'])+1) if i==len(x['key']) or x['key'][i]=='\\'}
 assert b-a<=ancestors,'Unplanned registry keys'
 h=Hive(new)
 for x in plan['changes']:
  actual=h.values(h.key(x['key']))[x['name']]
  assert actual['type']==x['type'] and actual['value']==x['value'],x
 return dict(changes_verified=len(plan['changes']),unrelated_values_unchanged=True,existing_keys_preserved=True,hive_checksum_valid=True,format_version_preserved=True,source_sha256=digest(old),patched_sha256=digest(new),hardware_ids=len(plan['hardware_mappings']))
def add_file(disk,path,payload):
 fs=FAT16(disk);assert path.upper() not in fs.files
 cb=fs.spc*fs.bps;parts=path.strip('/').upper().split('/');directory=fs.read(fs.rootat,fs.entries*32);offsets=[fs.rootat+i for i in range(0,len(directory),32)];parent_clusters=None
 def short(name):
  stem,_,ext=name.partition('.');assert 0<len(stem)<=8 and len(ext)<=3
  return stem.encode().ljust(8,b' ')+ext.encode().ljust(3,b' ')
 for part in parts[:-1]:
  item=next(directory[i:i+32] for i in range(0,len(directory),32) if directory[i:i+11]==short(part) and directory[i+11]&16)
  cluster=struct.unpack_from('<H',item,26)[0];parent_clusters=fs.clusters(cluster);directory=fs.chain(cluster)
  offsets=[fs.dataat+(c-2)*cb+i for c in parent_clusters for i in range(0,cb,32)]
 free_slot=next((i for i in range(0,len(directory),32) if directory[i] in (0,0xe5)),None)
 bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
 maxc=(fs.base+sectors*fs.bps-fs.dataat)//cb+1
 free=[c for c in range(2,min(maxc+1,len(fs.fat)//2)) if struct.unpack_from('<H',fs.fat,c*2)[0]==0]
 n=math.ceil(len(payload)/cb);assert n>0 and len(free)>=n+int(free_slot is None)
 fat=bytearray(fs.fat);changed=[];ranges=[]
 if free_slot is None:
  assert parent_clusters,'Cannot expand the FAT16 root'
  c=free.pop(0);struct.pack_into('<H',fat,parent_clusters[-1]*2,c);changed.append(parent_clusters[-1]);struct.pack_into('<H',fat,c*2,0xffff);changed.append(c)
  slot=fs.dataat+(c-2)*cb
  with disk.open('r+b') as f:f.seek(slot);f.write(bytes(cb));ranges.append((slot,slot+cb))
 else:slot=offsets[free_slot//32]
 owned=free[:n]
 for a,b in zip(owned,owned[1:]+[0xffff]):struct.pack_into('<H',fat,a*2,b);changed.append(a)
 entry=bytearray(32);entry[:11]=short(parts[-1]);entry[11]=0x20;struct.pack_into('<H',entry,24,0x5d4d);struct.pack_into('<H',entry,26,owned[0]);struct.pack_into('<I',entry,28,len(payload))
 padded=payload.ljust(n*cb,b'\0')
 with disk.open('r+b') as f:
  for k,c in enumerate(owned):
   at=fs.dataat+(c-2)*cb;f.seek(at);f.write(padded[k*cb:(k+1)*cb]);ranges.append((at,at+cb))
  for copy in range(fs.nf):
   base=fs.base+(fs.res+copy*fs.spf)*fs.bps
   assert fs.read(base,len(fs.fat))==fs.fat
   for c in changed:f.seek(base+c*2);f.write(fat[c*2:c*2+2]);ranges.append((base+c*2,base+c*2+2))
  f.seek(slot);f.write(entry);ranges.append((slot,slot+32))
 fs.close();fs=FAT16(disk);assert fs.content(path)==payload
 for copy in range(fs.nf):assert fs.read(fs.base+(fs.res+copy*fs.spf)*fs.bps,len(fat))==fat
 fs.close();return ranges,dict(path=path,created=True,size=len(payload),sha256=digest(payload),allocated_clusters=n)
def file_hashes(disk):
 fs=FAT16(disk)
 try:return {p:digest(fs.content(p)) for p in fs.files}
 finally:fs.close()
def resume_ranges():
 """Independently reconstruct the allowed byte ranges for an interrupted verification."""
 a=FAT16(SRC);b=FAT16(DST);ranges=[];changes=[];allowed_fat=set()
 try:
  path='/WINNT.1/SYSTEM32/CONFIG/SYSTEM';old=a.clusters(a.files[path]['cluster']);new=b.clusters(b.files[path]['cluster']);assert new[:len(old)]==old
  assert b.content(path)==(W/'SYSTEM.patched').read_bytes()
  allowed_fat.update(new[len(old):]);allowed_fat.add(old[-1])
  for name,payload in [(path,W/'SYSTEM.patched')]+[('/WINNT.1/SYSTEM32/DRIVERS/'+n.upper(),W/n) for n in ['intelide.sys','pciide.sys','inport.sys']]:
   entry=b.files[name];assert b.content(name)==payload.read_bytes()
   clusters=b.clusters(entry['cluster']);cb=b.spc*b.bps
   ranges.extend((b.dataat+(c-2)*cb,b.dataat+(c-1)*cb) for c in clusters)
   if name==path:ranges.append((entry['dir_offset']+28,entry['dir_offset']+32))
   else:
    assert name not in a.files;allowed_fat.update(clusters);ranges.append((entry['dir_offset'],entry['dir_offset']+32))
   changes.append(dict(path=name,sha256=sha(payload),size=payload.stat().st_size,created=name!=path))
  for c in range(len(a.fat)//2):
   if a.fat[c*2:c*2+2]!=b.fat[c*2:c*2+2]:
    assert c in allowed_fat and (c==old[-1] or a.fat[c*2:c*2+2]==b'\0\0')
    for copy in range(b.nf):
     at=b.base+(b.res+copy*b.spf)*b.bps+c*2;ranges.append((at,at+2))
  for copy in range(b.nf):assert b.read(b.base+(b.res+copy*b.spf)*b.bps,len(b.fat))==b.fat
 finally:a.close();b.close()
 return ranges,changes
def iso_hashes(path,kind='iso_path'):
 cd=pycdlib.PyCdlib();cd.open(str(path));out={}
 try:
  for parent,dirs,files in cd.walk(**{kind:'/'}):
   for name in files:
    p=parent.rstrip('/')+'/'+name;buf=io.BytesIO();cd.get_file_from_iso_fp(buf,**{kind:p});out[p]=digest(buf.getvalue())
 finally:cd.close()
 return out
def main():
 resume='--resume' in sys.argv
 stopped()
 if resume:assert VM.exists() and ISO.exists()
 else:assert not VM.exists() and not ISO.exists();assert shutil.disk_usage(R).free>4_000_000_000
 OUT.mkdir();validation=validate_hive();print('Registry plan and preservation checks passed.',flush=True)
 source_hash=sha(SRC);iso_source_hash=sha(ISO_SRC);assert iso_source_hash=='4d6944248d0c8e9b7951f4768fc33dfc105f70d74ad3a86a3861ec19deac4513'
 fs=FAT16(SRC);assert digest(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM'))==validation['source_sha256'];fs.close()
 before=file_hashes(SRC)
 if resume:ranges,changes=resume_ranges();written=None
 else:
  VM.mkdir();stopped();written=sparse_clone(SRC,DST);stopped();ranges=[];changes=[]
  rr,info=replace_existing(DST,'/WINNT.1/SYSTEM32/CONFIG/SYSTEM',(W/'SYSTEM.patched').read_bytes());ranges+=rr;changes.append(info)
  for name in ['intelide.sys','pciide.sys','inport.sys']:
   rr,info=add_file(DST,'/WINNT.1/SYSTEM32/DRIVERS/'+name.upper(),(W/name).read_bytes());ranges+=rr;changes.append(info)
 verify_other_bytes(SRC,DST,ranges);after=file_hashes(DST)
 assert set(after)-set(before)=={'/WINNT.1/SYSTEM32/DRIVERS/'+n for n in ['INTELIDE.SYS','PCIIDE.SYS','INPORT.SYS']}
 assert all(after[p]==v for p,v in before.items() if p!='/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
 assert sha(SRC)==source_hash;stopped();print('Preserved disk copy and three installed drivers verified.',flush=True)
 # Native source CAB, roundtrip verified. Existing media/storage binaries retained.
 roundtrip=W/'inport-roundtrip'
 if not resume:
  subprocess.run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(W/'inport.sys'),str(W/'INPORT.SY_')],check=True,capture_output=True)
  roundtrip.mkdir()
  subprocess.run(['C:/Windows/System32/expand.exe','-F:*',str(W/'INPORT.SY_'),str(roundtrip)],check=True,capture_output=True)
 assert digest(next(roundtrip.iterdir()).read_bytes())==digest((W/'inport.sys').read_bytes())
 modifications={'/I386/HIVESYS.INF':W/'HIVESYS.patched.INF','/I386/TXTSETUP.SIF':W/'TXTSETUP.patched.SIF','/I386/DOSNET.INF':W/'DOSNET.patched.INF','/I386/INPORT.SY_':W/'INPORT.SY_'}
 oldfiles=iso_hashes(ISO_SRC);cd=pycdlib.PyCdlib();cd.open(str(ISO_SRC));entry=cd.eltorito_boot_catalog.initial_entry;count=entry.sector_count
 with ISO_SRC.open('rb') as f:f.seek(entry.load_rba*2048);boot_bytes=f.read(count*512)
 boot_semantics=(entry.boot_indicator,entry.boot_media_type,entry.load_segment,entry.system_type,count)
 if not resume:
  for name,path in modifications.items():
   if name in oldfiles:cd.rm_file(iso_path=name)
   cd.add_file(str(path),iso_path=name,joliet_path=name)
  cd.write(str(ISO))
 cd.close();print('New ISO written; verifying all files and boot image.',flush=True)
 for kind in ['iso_path','joliet_path']:
  old_context=oldfiles if kind=='iso_path' else iso_hashes(ISO_SRC,kind)
  newfiles=iso_hashes(ISO,kind)
  for name,path in modifications.items():assert newfiles[name]==sha(path)
  assert all(newfiles[name]==value for name,value in old_context.items() if name not in modifications and 'BOOT.CAT' not in name), 'Unexpected media content changed'
  assert set(newfiles)-set(old_context)=={'/I386/INPORT.SY_'},'Unexpected ISO file additions'
 new=pycdlib.PyCdlib();new.open(str(ISO));entry=new.eltorito_boot_catalog.initial_entry
 assert (entry.boot_indicator,entry.boot_media_type,entry.load_segment,entry.system_type,entry.sector_count)==boot_semantics
 with ISO.open('rb') as f:f.seek(entry.load_rba*2048);assert f.read(count*512)==boot_bytes
 new.close();assert sha(ISO_SRC)==iso_source_hash
 shutil.copytree(SRC.parent/'nvr',VM/'nvr');shutil.copy2(SRC.parent/'boot-cd-386.img',VM/'boot-cd-386.img')
 cfg=(SRC.parent/'86box.cfg').read_text(encoding='utf-8-sig').replace(SRC.name,DST.name).replace('Windows 2000 - 386 installer v20 experimental.iso',ISO.name)
 cfg='\n'.join('uuid = '+str(uuid.uuid4()) if x.startswith('uuid = ') else x for x in cfg.splitlines())+'\n'
 (VM/'86box.cfg').write_text(cfg,encoding='utf-8')
 report=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=21,source_disk=str(SRC),source_disk_sha256=source_hash,disk=str(DST),disk_sha256=sha(DST),source_iso=str(ISO_SRC),source_iso_sha256=iso_source_hash,iso=str(ISO),iso_sha256=sha(ISO),iso_bytes=ISO.stat().st_size,sparse_written_bytes=written,registry_validation=validation,disk_changes=changes,media_changes={k:sha(v) for k,v in modifications.items()},unrelated_disk_bytes_unchanged=True,unrelated_installed_files_unchanged=True,unrelated_iso_files_unchanged=True,boot_image_verified=True,iso_and_joliet_verified=True,source_unchanged=True,hardware_unchanged=True,kernel_iteration=19,kernel_unchanged=True,sfc_original_unchanged=True,sp4_cab_unchanged=True,guest_launched=False,guest_tested=False,mouse_motion_verified=False,pci_boot_verified=False,report_dir=str(OUT),vm_config=str(VM/'86box.cfg'))
 for name in ['registry-plan.json','driver-validation.json']:
  shutil.copy2(W/name,OUT/name)
 (OUT/'report.json').write_text(json.dumps(report,indent=2)+'\n');(R/'reports/iteration21-summary.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'report':str(OUT/'report.json'),'iso':str(ISO),'disk':str(DST),'guest_launched':False},indent=2))
if __name__=='__main__':main()
