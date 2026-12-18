"""Keep v19 kernel media, restore the proven original SFC cabinet in a new ISO."""
from pathlib import Path
import hashlib,io,json,shutil,struct,subprocess,sys
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib
src=R.parent/'Windows 2000 - 386 installer v19 experimental.iso'
original=R.parent/'Windows 2000 - 386 installer v17 experimental.iso'
dest=R.parent/'Windows 2000 - 386 installer v20 experimental.iso'
work=R/'installer-v20';work.mkdir(exist_ok=True)
expected_original_sfc='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'
def sha_file(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert src.is_file() and original.is_file() and not dest.exists()
assert sha_file(src)=='824b5d7e8bf19baa68c3eb4f18433bcef285470e414ea49fb21ac3d838e87420'
assert shutil.disk_usage(R).free>800_000_000
old=pycdlib.PyCdlib();old.open(str(original));buffer=io.BytesIO();old.get_file_from_iso_fp(buffer,iso_path='/I386/SFC.DL_');old.close()
payload=buffer.getvalue();cab=work/'SFC.DL_';cab.write_bytes(payload)
expanded=work/'roundtrip';expanded.mkdir(exist_ok=True)
if not any(expanded.iterdir()):
 subprocess.run(['C:/Windows/System32/expand.exe','-F:sfc.dll',str(cab),str(expanded)],check=True,stdout=subprocess.DEVNULL)
roundtrip=list(expanded.iterdir())
assert len(roundtrip)==1 and sha_file(roundtrip[0])==expected_original_sfc
cd=pycdlib.PyCdlib();cd.open(str(src));boot=cd.eltorito_boot_catalog.initial_entry.record()
locations=[]
for kind in ['iso_path','joliet_path']:
 rec=cd.get_record(**{kind:'/I386/SFC.DL_'});par=rec.parent
 with src.open('rb') as f:f.seek(par.extent_location()*2048);directory=f.read(par.data_length)
 off=0
 while off<len(directory):
  n=directory[off]
  if not n:off=(off//2048+1)*2048;continue
  entry=directory[off:off+n]
  if entry[33:33+entry[32]]==rec.file_identifier():locations.append(par.extent_location()*2048+off+2)
  off+=n
assert len(locations)==2
cd.close()
vol=[]
with src.open('rb') as f:
 for sec in range(16,64):
  f.seek(sec*2048);b=f.read(2048)
  assert b[1:6]==b'CD001'
  if b[0] in (1,2):vol.append(sec*2048+80)
  if b[0]==255:break
assert len(vol)==2
lba=src.stat().st_size//2048
newlen=src.stat().st_size+(len(payload)+2047)//2048*2048
with src.open('rb') as a,dest.open('xb') as b:shutil.copyfileobj(a,b,1<<20)
with dest.open('r+b') as f:
 f.seek(lba*2048);f.write(payload.ljust((len(payload)+2047)//2048*2048,b'\0'))
 for at in locations:
  f.seek(at);f.write(struct.pack('<I',lba)+struct.pack('>I',lba)+struct.pack('<I',len(payload))+struct.pack('>I',len(payload)))
 for at in vol:
  f.seek(at);f.write(struct.pack('<I',newlen//2048)+struct.pack('>I',newlen//2048))
assert dest.stat().st_size==newlen
new=pycdlib.PyCdlib();new.open(str(dest))
for kind in ['iso_path','joliet_path']:
 buf=io.BytesIO();new.get_file_from_iso_fp(buf,**{kind:'/I386/SFC.DL_'});assert buf.getvalue()==payload
 for name in ('NTOSKRNL.EX_','NTKRNLMP.EX_','SP4.CAB','SETUPLDR.BIN'):
  a=pycdlib.PyCdlib();a.open(str(src));oldbuf=io.BytesIO();a.get_file_from_iso_fp(oldbuf,**{kind:'/I386/'+name});a.close()
  newbuf=io.BytesIO();new.get_file_from_iso_fp(newbuf,**{kind:'/I386/'+name});assert oldbuf.getvalue()==newbuf.getvalue(),name
assert new.eltorito_boot_catalog.initial_entry.record()==boot
new.close()
assert sha_file(src)=='824b5d7e8bf19baa68c3eb4f18433bcef285470e414ea49fb21ac3d838e87420'
report=dict(utc=datetime.now(timezone.utc).isoformat(),iso=str(dest),sha256=sha_file(dest),bytes=newlen,
 source=str(src),source_sha256=sha_file(src),original_sfc_sha256=expected_original_sfc,
 original_sfc_cab_sha256=hashlib.sha256(payload).hexdigest(),source_sfc_cab_sha256=None,
 sfc_cab_lba=lba,iso_and_joliet_verified=True,boot_catalog_unchanged=True,
 kernel_cabinets_and_sp4_unchanged=True,source_unchanged=True,
 compatibility_kernel_iteration=19,guest_control_screen='Loading personal settings; no bugcheck at time of build',
 signature_acceptance_not_claimed=True,installation_complete=False)
(R/'reports/iteration20-iso.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
