"""Build a separate installation ISO changing only the identified JE byte."""
from pathlib import Path
import sys,hashlib,io,json,struct,shutil
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib
import locate_setupldr_gate as gate
DEST=ROOT.parent/'Windows 2000 - 386 installer v1 experimental.iso'

def sha(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
 assert not DEST.exists(),'Refusing to overwrite existing ISO'
 gate.main() # Recheck exact source, detector, message table and 524 semantic cases.
 cd=pycdlib.PyCdlib();cd.open(str(gate.SOURCE))
 stream=io.BytesIO();cd.get_file_from_iso_fp(stream,iso_path='/I386/SETUPLDR.BIN')
 original=stream.getvalue();patched=bytearray(original)
 assert original[gate.SITE:gate.SITE+2]==b'\x74\x0b'
 patched[gate.SITE]=0xeb
 assert [i for i,(a,b) in enumerate(zip(original,patched)) if a!=b]==[gate.SITE]
 record=cd.get_record(iso_path='/I386/SETUPLDR.BIN')
 absolute=record.extent_location()*2048+gate.SITE
 assert absolute==0xbd512c6
 boot=cd.eltorito_boot_catalog.initial_entry
 boot_parameters=[boot.boot_indicator,boot.boot_media_type,boot.load_segment,
                  boot.system_type,boot.sector_count,boot.load_rba]
 cd.close()
 with gate.SOURCE.open('rb') as a,DEST.open('xb') as b:shutil.copyfileobj(a,b,1<<20)
 with DEST.open('r+b') as f:
  f.seek(absolute);assert f.read(2)==b'\x74\x0b'
  f.seek(absolute);f.write(b'\xeb')
 differences=[]
 with gate.SOURCE.open('rb') as a,DEST.open('rb') as b:
  offset=0
  while old:=a.read(1<<20):
   new=b.read(len(old));assert len(new)==len(old)
   if old!=new:differences.extend(offset+i for i,(x,y) in enumerate(zip(old,new)) if x!=y)
   offset+=len(old)
  assert not b.read(1)
 assert differences==[absolute]
 cd=pycdlib.PyCdlib();cd.open(str(DEST))
 for path in ({'iso_path':'/I386/SETUPLDR.BIN'},{'joliet_path':'/I386/SETUPLDR.BIN'}):
  stream=io.BytesIO();cd.get_file_from_iso_fp(stream,**path);assert stream.getvalue()==patched
 boot=cd.eltorito_boot_catalog.initial_entry
 assert boot_parameters==[boot.boot_indicator,boot.boot_media_type,boot.load_segment,
                         boot.system_type,boot.sector_count,boot.load_rba]
 cd.close()
 out=ROOT/'installer-v1';out.mkdir(exist_ok=True)
 (out/'setupldr.bin').write_bytes(patched)
 report={'date':'2026-10-07','source':str(gate.SOURCE),'source_sha256':sha(gate.SOURCE),
  'output':str(DEST),'output_sha256':sha(DEST),'bytes':DEST.stat().st_size,
  'loader_original_sha256':gate.LOADER_SHA,'loader_patched_sha256':hashlib.sha256(patched).hexdigest(),
  'loader_file_offset':hex(gate.SITE),'iso_absolute_offset':hex(absolute),
  'before':'74 0B','after':'EB 0B','iso_bytes_changed':1,
  'full_iso_comparison':True,'iso_and_joliet_verified':True,'boot_unchanged':True,
  'branch_test_cases':524,'source_preserved':True,
  'scope':'Only SETUPLDR explicit pre-486 CPU rejection bypass. Kernel/HAL/instructions not patched.'}
 assert report['source_sha256']==gate.SOURCE_SHA
 (ROOT/'reports/iteration1-iso.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps(report,indent=2))

if __name__=='__main__':main()
