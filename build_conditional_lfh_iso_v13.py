"""Pack tested conditional LSASS policy, retaining v11's opt-in registry value."""
from pathlib import Path
import sys,json,hashlib,io,shutil,struct
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib
src=R.parent/'Windows 2000 - 386 installer v11 experimental.iso';dst=R.parent/'Windows 2000 - 386 installer v13 experimental.iso'
assert not dst.exists()
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert digest(src)=='8027edb04aa8e9344fad53d34f4089223980c562f7f7920bda14ae5766971a29'
test=json.loads((R/'installer-v13/lfh-policy.json').read_text());assert all(x['passed'] for x in test['tests'])
cab=(R/'installer-v13/lsasrv.dl_').read_bytes();c=pycdlib.PyCdlib();c.open(str(src))
rec=c.get_record(iso_path='/I386/LSASRV.DL_');at=rec.extent_location()*2048;capacity=(rec.data_length+2047)//2048*2048;assert len(cab)<=capacity
boot=c.eltorito_boot_catalog.initial_entry.record();fields=[]
for kind in ['iso_path','joliet_path']:
 rec2=c.get_record(**{kind:'/I386/LSASRV.DL_'});assert rec2.extent_location()*2048==at
 parent=rec2.parent;pos=parent.extent_location()*2048
 with src.open('rb') as f:f.seek(pos);directory=f.read(parent.data_length)
 off=0;matches=[]
 while off<len(directory):
  n=directory[off]
  if not n:off=(off//2048+1)*2048;continue
  entry=directory[off:off+n]
  if entry[33:33+entry[32]]==rec2.file_identifier():
   assert struct.unpack_from('<I',entry,2)[0]*2048==at;matches.append(pos+off+10)
  off+=n
 assert len(matches)==1;fields+=matches
c.close();shutil.copy2(src,dst)
with dst.open('r+b') as f:
 f.seek(at);f.write(cab.ljust(capacity,b'\0'))
 for pos in fields:f.seek(pos);f.write(struct.pack('<I',len(cab))+struct.pack('>I',len(cab)))
allowed=[(at,at+capacity)]+[(a,a+8) for a in fields];changed=0
with src.open('rb') as a,dst.open('rb') as b:
 offset=0
 while old:=a.read(1<<20):
  new=b.read(len(old));assert len(old)==len(new)
  if old!=new:
   for k,(x,y) in enumerate(zip(old,new)):
    if x!=y:assert any(lo<=offset+k<hi for lo,hi in allowed);changed+=1
  offset+=len(old)
 assert not b.read(1)
c=pycdlib.PyCdlib();c.open(str(dst))
for kind in ['iso_path','joliet_path']:
 s=io.BytesIO();c.get_file_from_iso_fp(s,**{kind:'/I386/LSASRV.DL_'});assert s.getvalue()==cab
 s=io.BytesIO();c.get_file_from_iso_fp(s,**{kind:'/I386/HIVESFT.INF'});assert b'"UseLowFragHeap",0x00010001,0x1' in s.getvalue()
assert c.eltorito_boot_catalog.initial_entry.record()==boot;c.close()
value=digest(dst);dst.with_suffix('.iso.sha256').write_text(value+'  '+dst.name+'\n')
report={'output_iso':str(dst),'output_iso_sha256':value,'bytes':dst.stat().st_size,'source':'v11','changed_bytes':changed,'only_lsasrv_cabinet_and_directory_lengths_changed':True,'boot_and_kernel_unchanged':True,'registry_opt_in':1,'policy':'LFH requested only when UseLowFragHeap is nonzero AND Windows reports hardware CX8','lsasrv_sha256':test['patched_sha256'],'branch_tests_passed':test['test_cases'],'iso_and_joliet_verified':True,'full_386_486_pentium_boot_tested':False,'running_v12_unchanged':True}
(R/'reports/iteration13-iso.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
