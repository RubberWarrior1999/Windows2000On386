"""Create an isolated v12 VM/ISO with only LSASS UseLowFragHeap disabled."""
from pathlib import Path
import sys, shutil, hashlib, struct, json, io, uuid
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
import pycdlib
src=R/'vm/windows2000-386-v11';dst=R/'vm/windows2000-386-v12'
assert not dst.exists()
cap=json.loads((R/'reports/v11-before-lfh-copy/capture.json').read_text())
assert cap['pause_confirmed'] and cap['stable_two_reads']
iso_src=R.parent/'Windows 2000 - 386 installer v11 experimental.iso'
iso_dst=R.parent/'Windows 2000 - 386 installer v12 experimental.iso'
assert not iso_dst.exists()
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def lfh_inf(raw):
 old=b'"UseLowFragHeap",0x00010001,0x1';new=b'"UseLowFragHeap",0x00010001,0x0'
 if raw[:2]==b'\xff\xfe':old=old.decode().encode('utf-16le');new=new.decode().encode('utf-16le')
 assert raw.count(old)==1
 return raw.replace(old,new)
c=pycdlib.PyCdlib();c.open(str(iso_src));b=io.BytesIO();c.get_file_from_iso_fp(b,iso_path='/I386/HIVESFT.INF')
inf=b.getvalue();newinf=lfh_inf(inf);at=c.get_record(iso_path='/I386/HIVESFT.INF').extent_location()*2048;c.close()
assert shutil.disk_usage(R).free>iso_src.stat().st_size+(src/'windows2000-v11-2gb.img').stat().st_size+(256<<20)
dst.mkdir();(dst/'nvr').mkdir()
for name in ['boot-cd-386.img','nvr/asus386.nvr']:shutil.copy2(src/name,dst/name)
disk=dst/'windows2000-v12-2gb.img';shutil.copy2(src/'windows2000-v11-2gb.img',disk)
before=digest(disk);assert before==digest(src/'windows2000-v11-2gb.img')
f=FAT16(disk);changes=[];writes=[]
for name in ['/WINNT.1/SYSTEM32/CONFIG/SYSTEM','/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT','/WINNT.1/SYSTEM32/CONFIG/SYSTEM.SAV']:
 raw=f.content(name);h=Hive(raw);assert struct.unpack_from('<I',raw,4)==struct.unpack_from('<I',raw,8)
 payload=bytearray(raw);edits=[]
 for control in ['ControlSet001','ControlSet002']:
  try:v=h.values(h.key(control+'\\Control\\Lsa'))['UseLowFragHeap']
  except (StopIteration,KeyError):continue
  assert v['type']==4 and v['length']==4 and v['value']==1
  off=int(v['data_offset'],16);assert off>=4096;payload[off:off+4]=bytes(4)
  edits.append({'key':control+'\\Control\\Lsa\\UseLowFragHeap','before':1,'after':0,'offset':off})
 assert edits and payload[:4096]==raw[:4096]
 changes.append({'path':name,'before_sha256':hashlib.sha256(raw).hexdigest(),'after_sha256':hashlib.sha256(payload).hexdigest(),'registry_edits':edits})
 writes.append((name,bytes(payload)))
for name in f.files:
 if name.endswith('/HIVESFT.INF'):
  raw=f.content(name);payload=lfh_inf(raw);writes.append((name,payload));changes.append({'path':name,'change':'UseLowFragHeap 1 to 0'})
kernel=f.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE');assert kernel==(R/'installer-v11/ntoskrnl.exe').read_bytes()
ranges=[];cb=f.spc*f.bps
for name,payload in writes:
 e=f.files[name];assert len(payload)==len(f.content(name))
 for i,cluster in enumerate(f.clusters(e['cluster'])):
  part=payload[i*cb:(i+1)*cb]
  if part:ranges.append((f.dataat+(cluster-2)*cb,part))
f.close()
with disk.open('r+b') as handle:
 for off,part in ranges:handle.seek(off);handle.write(part)
f=FAT16(disk)
for name,payload in writes:assert f.content(name)==payload
assert f.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')==kernel;f.close()
shutil.copy2(iso_src,iso_dst)
with iso_dst.open('r+b') as handle:
 handle.seek(at);assert handle.read(len(inf))==inf;handle.seek(at);handle.write(newinf)
diff=[]
with iso_src.open('rb') as a,iso_dst.open('rb') as b:
 pos=0
 while aa:=a.read(1<<20):
  bb=b.read(len(aa))
  if aa!=bb:diff.extend(pos+i for i,(x,y) in enumerate(zip(aa,bb)) if x!=y)
  pos+=len(aa)
assert len(diff)==1 and at<=diff[0]<at+len(inf)
c=pycdlib.PyCdlib();c.open(str(iso_dst));b=io.BytesIO();c.get_file_from_iso_fp(b,iso_path='/I386/HIVESFT.INF');assert b.getvalue()==newinf;c.close()
cfg=(src/'86box.cfg').read_text().replace('windows2000-v11-2gb.img',disk.name).replace(iso_src.name,iso_dst.name)
cfg='\n'.join('uuid = '+str(uuid.uuid4()) if line.startswith('uuid = ') else line for line in cfg.splitlines())+'\n';(dst/'86box.cfg').write_text(cfg)
iso_sha=digest(iso_dst);iso_dst.with_suffix('.iso.sha256').write_text(iso_sha+'  '+iso_dst.name+'\n')
report={'source_vm':str(src),'vm':str(dst),'source_vm_was_paused':True,'source_disk_sha256':before,'clone_disk_sha256_after':digest(disk),'changes':changes,'kernel_unchanged_v11':True,'kernel_sha256':hashlib.sha256(kernel).hexdigest(),'cx8_emulation_retained':True,'iso':str(iso_dst),'iso_sha256':iso_sha,'iso_differences':diff,'iso_only_change':'HIVESFT.INF UseLowFragHeap=0','validation_pending':True,'installation_complete':False}
(R/'reports/iteration12-lfh-off.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
