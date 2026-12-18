"""Append verified kernel cabinets, including SP4 recovery members from v18 onward."""
from pathlib import Path
import sys,io,json,hashlib,struct,subprocess,shutil
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib
ITERATION=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'3'))
OUT=R/f'installer-v{ITERATION}';SOURCE=R.parent/'Windows 2000 - 386 installer v2 experimental.iso';DEST=R.parent/f'Windows 2000 - 386 installer v{ITERATION} experimental.iso'
if ITERATION>=14:SOURCE=R.parent/'Windows 2000 - 386 installer v13 experimental.iso'
if ITERATION>=15:SOURCE=R.parent/'Windows 2000 - 386 installer v14 experimental.iso'
if ITERATION>=16:SOURCE=R.parent/'Windows 2000 - 386 installer v15 experimental.iso'
if ITERATION>=17:SOURCE=R.parent/'Windows 2000 - 386 installer v16 experimental.iso'
if ITERATION>=18:SOURCE=R.parent/'Windows 2000 - 386 installer v17 experimental.iso'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def cabinet(name):
 cab=name[:-1]+'_';ddf=OUT/(name+'.ddf')
 ddf.write_text('\n'.join(['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21',f'.Set CabinetNameTemplate={cab}',f'.Set DiskDirectoryTemplate="{OUT}"',f'.Set RptFileName="{OUT}/{name}.rpt"',f'.Set InfFileName="{OUT}/{name}.inf"',f'"{OUT/name}" {name}','']))
 subprocess.run(['C:/Windows/System32/makecab.exe','/F',str(ddf)],check=True,stdout=subprocess.DEVNULL)
 verify=OUT/'roundtrip';verify.mkdir(exist_ok=True)
 subprocess.run(['C:/Windows/System32/expand.exe','-r',str(OUT/cab),str(verify)],check=True,stdout=subprocess.DEVNULL)
 assert (verify/name).read_bytes()==(OUT/name).read_bytes();return cab
def build():
 assert not DEST.exists() and not (R/f'reports/iteration{ITERATION}-iso.json').exists()
 if ITERATION>=16:
  # Do not publish another kernel with only a small selection of trap tests.
  from verify_driver_matrix_gate import verify
  driver_matrix=verify(ITERATION)
 assert sha(SOURCE)==('2d74057d489acb51ce9a49b19f7345b8f33b103d9b27f4320da5d7f8c42f03cb' if ITERATION>=18 else 'c47fa0dd49689064ebd959e876660b4cd446c46640182e8ca3ff15f78a29882c' if ITERATION>=17 else 'caf8b98527da1db5b46e1079a41b9f2d9e9965d0cc3db94cf518080bb931a3f2' if ITERATION>=16 else '4b8021a600eceadbcd6d16141c0a54d72a75e243f32e69b406615ae9e7544a57' if ITERATION>=15 else 'fde5a026194559ebffb8839721b1b8f0364bc35408a94b6fafa0112cf8519947' if ITERATION>=14 else 'c04ce5d8011e2d7d5a92c4e63a4cf01548a7c240554e9a941f767340bbbba447')
 if ITERATION>=17:
  animation=json.loads((R/f'reports/iteration{ITERATION}-animation-tests.json').read_text())
  assert len(animation)==2 and all(x['passed'] and x['period_ms']==200 and x['kernel_sha256']==sha(OUT/x['kernel']) for x in animation)
 tests=json.loads((R/f'reports/iteration{ITERATION}-shim-tests.json').read_text());assert all(x['passed'] for x in tests)
 if ITERATION>=14:
  for group in ['shlwapi']:
   extra=json.loads((R/f'reports/iteration{ITERATION}-{group}-tests.json').read_text())
   assert len(extra)==2
   for test in extra:assert test['passed'] and test['kernel_sha256']==sha(OUT/test['kernel'])
  indirect=json.loads((R/f'reports/iteration{ITERATION}-indirect-native-trap-tests.json').read_text())
  assert indirect['status']=='PASS' and indirect['kernel_sha256']==sha(OUT/'ntoskrnl.exe')
 if ITERATION>=9:
  cr4tests=json.loads((R/f'reports/iteration{ITERATION}-cr4-tests.json').read_text())
  assert len(cr4tests)==2
  for test in cr4tests:assert test['passed'] and test['kernel_sha256']==sha(OUT/test['kernel'])
 if ITERATION>=10:
  for group in ['cow','interlocked']:
   extra=json.loads((R/f'reports/iteration{ITERATION}-{group}-tests.json').read_text());assert len(extra)==2
   for test in extra:assert test['passed'] and test['kernel_sha256']==sha(OUT/test['kernel'])
 if ITERATION>=18:
  added=json.loads((R/f'reports/iteration{ITERATION}-user-tests.json').read_text())
  assert len(added)==2 and all(t['passed'] and t['sites']>=172 and t['kernel_sha256']==sha(OUT/t['kernel']) for t in added)
  policy=json.loads((OUT/'sfc-policy.json').read_text());policy_tests=json.loads((R/f'reports/iteration{ITERATION}-sfc-policy-tests.json').read_text())
  assert policy_tests['status']=='PASS' and policy_tests['sfc_sha256']==policy['output_sha256']==sha(OUT/'sfc.dll')
  calls=json.loads((R/f'reports/iteration{ITERATION}-sfc-callsites-tests.json').read_text())
  assert calls['status']=='PASS' and calls['cases']==6 and calls['sfc_sha256']==policy['output_sha256']
  for kernel in ['ntoskrnl.exe','ntkrnlmp.exe']:
   assert next(e['sha256'] for e in policy['entries'] if e['name']==kernel)==sha(OUT/kernel)
 cabs=[cabinet(n) for n in ['ntkrnlmp.exe','ntoskrnl.exe']]
 if ITERATION>=18:cabs.append(cabinet('sfc.dll'))
 payloads={name:OUT/name for name in cabs};sp4_report=None
 if ITERATION>=18:
  from rebuild_sp4_cab import rebuild
  sp4_path,sp4_report=rebuild(SOURCE,OUT,OUT/'sp4-rebuild')
  cabs.append('SP4.CAB');payloads['SP4.CAB']=sp4_path
 cd=pycdlib.PyCdlib();cd.open(str(SOURCE));boot=cd.eltorito_boot_catalog.initial_entry.record();changes=[];newlen=SOURCE.stat().st_size;assert newlen%2048==0
 for name in cabs:
  payload=payloads[name].read_bytes();lba=newlen//2048;newlen+=(len(payload)+2047)//2048*2048
  locations=[]
  for kind in ['iso_path','joliet_path']:
   r=cd.get_record(**{kind:'/I386/'+name.upper()});par=r.parent
   with SOURCE.open('rb') as f:f.seek(par.extent_location()*2048);directory=f.read(par.data_length)
   off=0
   while off<len(directory):
    n=directory[off]
    if not n:off=(off//2048+1)*2048;continue
    e=directory[off:off+n]
    if e[33:33+e[32]]==r.file_identifier():locations.append(par.extent_location()*2048+off+2)
    off+=n
  assert len(locations)==2
  changes.append(dict(cabinet=name,lba=lba,size=len(payload),directory_fields=locations))
 cd.close();volume=[]
 with SOURCE.open('rb') as f:
  for sec in range(16,64):
   f.seek(sec*2048);b=f.read(2048);assert b[1:6]==b'CD001'
   if b[0] in [1,2]:volume.append(sec*2048+80)
   if b[0]==255:break
 assert len(volume)==2
 with SOURCE.open('rb') as f,DEST.open('xb') as z:shutil.copyfileobj(f,z,1<<20)
 with DEST.open('r+b') as f:
  for c in changes:
   f.seek(c['lba']*2048);b=payloads[c['cabinet']].read_bytes();f.write(b.ljust((len(b)+2047)//2048*2048,b'\0'))
   for at in c['directory_fields']:
    f.seek(at);f.write(struct.pack('<I',c['lba'])+struct.pack('>I',c['lba'])+struct.pack('<I',c['size'])+struct.pack('>I',c['size']))
  for at in volume:f.seek(at);f.write(struct.pack('<I',newlen//2048)+struct.pack('>I',newlen//2048))
 assert DEST.stat().st_size==newlen
 allowed=[(at,at+16) for c in changes for at in c['directory_fields']]+[(at,at+8) for at in volume]
 different=0
 with SOURCE.open('rb') as a,DEST.open('rb') as z:
  off=0
  while b:=a.read(1<<20):
   n=z.read(len(b))
   if b!=n:
    for k,(x,y) in enumerate(zip(b,n)):
     if x!=y:assert any(lo<=off+k<hi for lo,hi in allowed),hex(off+k);different+=1
   off+=len(b)
 cd=pycdlib.PyCdlib();cd.open(str(DEST))
 for kind in ['iso_path','joliet_path']:
  for c in changes:
   b=io.BytesIO();cd.get_file_from_iso_fp(b,**{kind:'/I386/'+c['cabinet'].upper()});assert b.getvalue()==payloads[c['cabinet']].read_bytes()
  b=io.BytesIO();cd.get_file_from_iso_fp(b,**{kind:'/I386/SETUPLDR.BIN'});assert hashlib.sha256(b.getvalue()).hexdigest()=='2997f70df08116380664600914964011866ee89960a1fd8edea4743c2782a9a7'
 assert cd.eltorito_boot_catalog.initial_entry.record()==boot;cd.close()
 report=dict(output_iso=str(DEST),output_iso_sha256=sha(DEST),source_iso_sha256=sha(SOURCE),bytes=newlen,cabinets=changes,changed_original_bytes=different,all_prior_payloads_and_boot_lbas_preserved=True,iso_and_joliet_verified=True,cab_roundtrips_verified=True,tests=tests)
 if sp4_report:report['sp4_recovery_cabinet']=sp4_report
 if ITERATION>=18:report['sfc_compatibility_policy']=dict(sha256=policy['output_sha256'],scope=policy['scope'],offline_tests_passed=True,guest_native_trust_tested=False)
 (R/f'reports/iteration{ITERATION}-iso.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
if __name__=='__main__':build()
