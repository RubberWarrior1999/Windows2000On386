"""Clone stopped v10 and add three reversible LSASS diagnostic spin points."""
from pathlib import Path
import sys, shutil, subprocess, hashlib, json, uuid
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile
src=R/'vm/windows2000-386-v10'; dst=R/'vm/windows2000-386-lsass-diag'
assert not dst.exists()
ps=subprocess.run(['powershell','-NoProfile','-Command',"Get-Process -Name 86Box -ErrorAction SilentlyContinue | Select-Object Id,Path; exit 0"],capture_output=True,text=True,check=True)
assert not ps.stdout.strip(), ps.stdout
dst.mkdir();(dst/'nvr').mkdir()
for name in ['boot-cd-386.img','nvr/asus386.nvr']:
 shutil.copy2(src/name,dst/name)
disk=dst/'windows2000-lsass-diag.img'
with (src/'windows2000-v10-2gb.img').open('rb') as a,disk.open('xb') as b:
 shutil.copyfileobj(a,b,1<<20)
fs=FAT16(disk);name='/WINNT.1/SYSTEM32/LSASS.EXE';original=fs.content(name)
assert original==(R/'reports/v10-wait-investigation-a/lsass.exe').read_bytes()
p=pefile.PE(data=original);payload=bytearray(original);sites=[]
for va,expected in [(0x10012af,'6a01'),(0x10012f2,'6a01'),(0x10015b6,'56e8')]:
 off=p.get_offset_from_rva(va-p.OPTIONAL_HEADER.ImageBase)
 assert payload[off:off+2]==bytes.fromhex(expected)
 payload[off:off+2]=b'\xeb\xfe';sites.append({'va':hex(va),'file_offset':off,'original':expected,'diagnostic':'ebfe'})
q=pefile.PE(data=bytes(payload));q.OPTIONAL_HEADER.CheckSum=q.generate_checksum();payload=q.write()
e=fs.files[name];cb=fs.spc*fs.bps;ranges=[]
for i,c in enumerate(fs.clusters(e['cluster'])):
 part=payload[i*cb:(i+1)*cb]
 if part:ranges.append((fs.dataat+(c-2)*cb,part))
fs.close()
with disk.open('r+b') as f:
 for off,part in ranges:f.seek(off);f.write(part)
fs=FAT16(disk);assert fs.content(name)==payload;fs.close()
cfg=(src/'86box.cfg').read_text().replace('windows2000-v10-2gb.img',disk.name)
cfg='\n'.join('uuid = '+str(uuid.uuid4()) if l.startswith('uuid = ') else l for l in cfg.splitlines())+'\n'
(dst/'86box.cfg').write_text(cfg)
report={'vm':str(dst),'diagnostic_only':True,'original_vm_preserved':str(src),'sites':sites,'original_sha256':hashlib.sha256(original).hexdigest(),'diagnostic_sha256':hashlib.sha256(payload).hexdigest(),'purpose':'Stop inside outer SEH filters or before initializer returns; retain exception or ESI status.'}
(R/'reports/lsass-diagnostic-preparation.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
