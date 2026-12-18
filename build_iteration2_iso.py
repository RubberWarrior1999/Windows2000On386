"""Second independent ISO: retain loader patch and bypass proven kernel gate."""
from pathlib import Path
import sys,hashlib,struct,json,io,shutil,subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,pycdlib
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_ESI,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EFLAGS
V1=R.parent/'Windows 2000 - 386 installer v1 experimental.iso'
DEST=R.parent/'Windows 2000 - 386 installer v2 experimental.iso'
OUT=R/'installer-v2'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def kernel():
 if '--resume-kernel' not in sys.argv:assert not OUT.exists(),'Preserve existing outputs'
 assert not (OUT/'kernel-patch.json').exists(),'Preserve completed kernel build'
 OUT.mkdir(exist_ok=True)
 source=R/'expanded/ntkrnlmp.exe'
 assert sha(source)=='0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81'
 b=source.read_bytes();p=pefile.PE(data=b)
 site=p.get_offset_from_rva(0x15742e);assert site==0x15742e
 assert b[site-4:site+17].hex()=='807e1803750f53535368860300006a5de8974dedff'
 patched=bytearray(b);patched[site]=0xeb
 checksum_at=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
 q=pefile.PE(data=bytes(patched));new_checksum=q.generate_checksum()
 struct.pack_into('<I',patched,checksum_at,new_checksum)
 q=pefile.PE(data=bytes(patched));assert q.verify_checksum()
 diffs=[i for i,(a,z) in enumerate(zip(b,patched)) if a!=z]
 assert site in diffs and set(diffs)<={site,*range(checksum_at,checksum_at+4)}
 cases=0
 for ispatched in [False,True]:
  code=bytes(patched if ispatched else b)[site-4:site+17]
  for cpu in range(256):
   for flags in [2,0x202,0x8d7,0x246]:
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x100000,0x1000);u.mem_write(0x100000,code)
    u.mem_map(0x200000,0x2000);u.mem_write(0x200018,bytes([cpu]))
    u.reg_write(UC_X86_REG_ESI,0x200000);u.reg_write(UC_X86_REG_EBX,0)
    u.reg_write(UC_X86_REG_ESP,0x201ff0);u.reg_write(UC_X86_REG_EFLAGS,flags)
    stops=[]
    def hook(uc,a,size,_):
     if a in [0x100006,0x100015]:stops.append(a);uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(0x100000,0x100015,count=20)
    # Unicorn end address does not trigger hook; distinguish via EIP.
    from unicorn.x86_const import UC_X86_REG_EIP
    stop=stops[0] if stops else u.reg_read(UC_X86_REG_EIP)
    assert stop==(0x100006 if cpu==3 and not ispatched else 0x100015)
    assert u.reg_read(UC_X86_REG_ESI)==0x200000
    assert u.reg_read(UC_X86_REG_ESP)==0x201ff0
    assert u.mem_read(0x200018,1)==bytes([cpu]);cases+=1
 if (OUT/'ntkrnlmp.exe').exists():assert (OUT/'ntkrnlmp.exe').read_bytes()==patched
 else:(OUT/'ntkrnlmp.exe').write_bytes(patched)
 ddf='\n'.join(['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on',
 '.Set CompressionType=LZX','.Set CompressionMemory=21',
 '.Set CabinetNameTemplate=ntkrnlmp.ex_',f'.Set DiskDirectoryTemplate="{OUT}"',
 f'.Set RptFileName="{OUT}/makecab.rpt"',f'.Set InfFileName="{OUT}/makecab.inf"',
 f'"{OUT}/ntkrnlmp.exe" ntkrnlmp.exe',''])
 (OUT/'kernel.ddf').write_text(ddf,encoding='utf-8')
 subprocess.run(['C:/Windows/System32/makecab.exe','/F',str(OUT/'kernel.ddf')],check=True,stdout=subprocess.DEVNULL)
 verify=OUT/'roundtrip-r';verify.mkdir(exist_ok=True)
 subprocess.run(['C:/Windows/System32/expand.exe','-r',str(OUT/'ntkrnlmp.ex_'),str(verify)],check=True)
 assert (verify/'ntkrnlmp.exe').read_bytes()==patched
 report={'source_kernel_sha256':sha(source),'patched_kernel_sha256':sha(OUT/'ntkrnlmp.exe'),
  'branch_file_offset':hex(site),'branch_before':'75 0F','branch_after':'EB 0F',
  'checksum_offset':hex(checksum_at),'checksum_before':hex(p.OPTIONAL_HEADER.CheckSum),
  'checksum_after':hex(new_checksum),'kernel_changed_offsets':[hex(x) for x in diffs],
  'semantic_cases':cases,'cab_roundtrip_verified':True,'cab_bytes':(OUT/'ntkrnlmp.ex_').stat().st_size}
 (OUT/'kernel-patch.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps(report,indent=2))
def iso():
 if '--resume-iso' not in sys.argv:assert not DEST.exists(),'Preserve existing ISO'
 assert not (R/'reports/iteration2-iso.json').exists(),'Preserve completed ISO'
 report=json.loads((OUT/'kernel-patch.json').read_text())
 assert sha(V1)=='06eb84c9bb525a2bfad3382c40c23111c48d4926f20fa88fb607ce1275d4ad0f'
 cab=(OUT/'ntkrnlmp.ex_').read_bytes()
 cd=pycdlib.PyCdlib();cd.open(str(V1))
 rec=cd.get_record(iso_path='/I386/NTKRNLMP.EX_');start=rec.extent_location()*2048
 capacity=((rec.data_length+2047)//2048)*2048
 assert len(cab)<=capacity,(len(cab),capacity)
 boot=cd.eltorito_boot_catalog.initial_entry.record()
 directory_edits=[]
 for kind in ['iso_path','joliet_path']:
  r=cd.get_record(**{kind:'/I386/NTKRNLMP.EX_'})
  assert r.extent_location()*2048==start
  parent=r.parent;at=parent.extent_location()*2048
  with V1.open('rb') as f:f.seek(at);directory=f.read(parent.data_length)
  positions=[];offset=0
  while offset<len(directory):
   n=directory[offset]
   if not n:offset=((offset//2048)+1)*2048;continue
   entry=directory[offset:offset+n]
   if entry[33:33+entry[32]]==r.file_identifier():
    assert struct.unpack_from('<I',entry,2)[0]*2048==start
    assert struct.unpack_from('<I',entry,10)[0]==rec.data_length
    positions.append(at+offset+10)
   offset+=n
  assert len(positions)==1,positions
  directory_edits.extend(positions)
 cd.close()
 with V1.open('rb') as a,DEST.open('wb' if '--resume-iso' in sys.argv else 'xb') as z:shutil.copyfileobj(a,z,1<<20)
 # Preserve the original directory layout and unrelated metadata byte-exact.
 with DEST.open('r+b') as f:
  f.seek(start);f.write(cab.ljust(capacity,b'\0'))
  for pos in directory_edits:
   f.seek(pos);f.write(struct.pack('<I',len(cab))+struct.pack('>I',len(cab)))
 cd=pycdlib.PyCdlib();cd.open(str(DEST))
 for kind in ['iso_path','joliet_path']:
  a=io.BytesIO();cd.get_file_from_iso_fp(a,**{kind:'/I386/NTKRNLMP.EX_'});assert a.getvalue()==cab
  a=io.BytesIO();cd.get_file_from_iso_fp(a,**{kind:'/I386/SETUPLDR.BIN'});assert hashlib.sha256(a.getvalue()).hexdigest()=='2997f70df08116380664600914964011866ee89960a1fd8edea4743c2782a9a7'
 assert cd.eltorito_boot_catalog.initial_entry.record()==boot;cd.close()
 allowed=[(start,start+capacity)]+[(a,a+8) for a in directory_edits]
 count=0
 with V1.open('rb') as a,DEST.open('rb') as z:
  off=0
  while old:=a.read(1<<20):
   new=z.read(len(old));assert len(new)==len(old)
   if old!=new:
    for i,(x,y) in enumerate(zip(old,new)):
     if x!=y:assert any(lo<=off+i<hi for lo,hi in allowed),hex(off+i);count+=1
   off+=len(old)
  assert not z.read(1)
 assert sha(V1)=='06eb84c9bb525a2bfad3382c40c23111c48d4926f20fa88fb607ce1275d4ad0f'
 report.update({'source_iso':str(V1),'output_iso':str(DEST),'output_iso_sha256':sha(DEST),
 'bytes':DEST.stat().st_size,'compressed_kernel_lba':start//2048,'cab_capacity':capacity,
 'full_comparison_changed_bytes':count,'all_changes_within_kernel_payload_or_two_file_size_fields':True,
 'directory_size_field_offsets':[hex(x) for x in directory_edits],
 'iso_and_joliet_verified':True,'eltorito_unchanged':True,'v1_preserved':True})
 (R/'reports/iteration2-iso.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps(report,indent=2))
if __name__=='__main__':
 if '--iso' in sys.argv:iso()
 else:kernel()
