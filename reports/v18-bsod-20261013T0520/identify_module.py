from pathlib import Path
import hashlib,json,sys
R=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
want=(0x4858ddd0,0x51d12,320256);rva=0x45bad
root=R/'reports/driver-audit-20261010T0940/binaries'
hits=[]
for p in root.rglob('*'):
 if not p.is_file():continue
 try:
  pe=pefile.PE(str(p),fast_load=True)
  got=pe.FILE_HEADER.TimeDateStamp,pe.OPTIONAL_HEADER.CheckSum,pe.OPTIONAL_HEADER.SizeOfImage
  if got==want:
   b=p.read_bytes();hits.append(dict(path=str(p),sha256=hashlib.sha256(b).hexdigest(),rva_bytes=pe.get_data(rva,16).hex()))
 except Exception:pass
out=dict(expected_timestamp=hex(want[0]),expected_checksum=hex(want[1]),expected_image_size=want[2],rva=hex(rva),matches=hits)
(Path(__file__).parent/'module.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
