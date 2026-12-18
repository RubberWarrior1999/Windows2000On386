"""Offline v17 -> v18 preserved installation, with exact verified replacements.

Requires all 86Box instances closed. Archives the mistakenly created fresh v18
disk before reusing its allocated space; keeps v17 completely unchanged.
"""
from pathlib import Path
import sys,json,hashlib,struct,math,shutil,subprocess,uuid,zipfile,re
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from prepare_iteration1_vm import replace_fat_file
OLD=R/'vm/windows2000-386-v17'; VM=R/'vm/windows2000-386-v18'
SRC=OLD/'windows2000-v17-2gb.img'; DST=VM/'windows2000-v18-2gb.img'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def stopped():
 p=subprocess.run(['powershell','-NoProfile','-Command',"@(Get-Process 86Box -ErrorAction SilentlyContinue).Count"],check=True,capture_output=True,text=True)
 assert p.stdout.strip()=='0','Close both 86Box instances before copying or writing'
def replace_existing(disk,path,payload):
 fs=FAT16(disk);entry=fs.files[path];before=fs.content(path)
 cb=fs.spc*fs.bps;clusters=fs.clusters(entry['cluster']);owned=set(clusters)
 for name,e in fs.files.items():
  if name!=path:assert not owned.intersection(fs.clusters(e['cluster']))
 bpb=fs.read(fs.base,512)
 sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
 maxcluster=(fs.base+sectors*fs.bps-fs.dataat)//cb+1
 needed=max(0,math.ceil(len(payload)/cb)-len(clusters))
 free=[c for c in range(2,min(maxcluster+1,len(fs.fat)//2)) if struct.unpack_from('<H',fs.fat,c*2)[0]==0]
 assert len(free)>=needed
 extra=free[:needed];newfat=bytearray(fs.fat);links=[]
 if extra:
  for a,b in zip([clusters[-1]]+extra,extra+[0xffff]):
   struct.pack_into('<H',newfat,a*2,b);links.append(a)
 clusters+=extra
 for i in range(fs.nf):
  assert fs.read(fs.base+(fs.res+i*fs.spf)*fs.bps,len(fs.fat))==fs.fat
 ranges=[];padded=payload.ljust(len(clusters)*cb,b'\0')
 with disk.open('r+b') as f:
  for k,c in enumerate(clusters):
   at=fs.dataat+(c-2)*cb;f.seek(at);f.write(padded[k*cb:(k+1)*cb]);ranges.append((at,at+cb))
  for i in range(fs.nf):
   fatat=fs.base+(fs.res+i*fs.spf)*fs.bps
   for c in links:
    at=fatat+c*2;f.seek(at);f.write(newfat[c*2:c*2+2]);ranges.append((at,at+2))
  at=entry['dir_offset']+28;f.seek(at);f.write(struct.pack('<I',len(payload)));ranges.append((at,at+4))
 fs.close();check=FAT16(disk)
 assert check.content(path)==payload
 for i in range(check.nf):assert check.read(check.base+(check.res+i*check.spf)*check.bps,len(newfat))==newfat
 check.close()
 return ranges,dict(path=path,before_sha256=hashlib.sha256(before).hexdigest(),after_sha256=hashlib.sha256(payload).hexdigest(),before_bytes=len(before),after_bytes=len(payload),new_clusters=len(extra))
def main():
 stopped()
 assert SRC!=DST and SRC.is_file() and DST.is_file()
 summary=json.loads((R/'reports/iteration18-summary.json').read_text())
 assert summary['offline_tests_passed'] and summary['test_cases']==175334
 inputs=[('/WINNT.1/SYSTEM32/NTOSKRNL.EXE',R/'installer-v18/ntoskrnl.exe','9b7c75b093e83391610b4a1743659d7ca9d8da6eed746fcebf6af015ec92614e','84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152'),
 ('/WINNT.1/SYSTEM32/SFC.DLL',R/'installer-v18/sfc.dll','e75ea59ab74123f23f988750b602c6895e7dcd9c1744a0de4625d4c626442ff1','6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'),
 ('/WINNT.1/SYSTEM32/DLLCACHE/SFC.DLL',R/'installer-v18/sfc.dll','e75ea59ab74123f23f988750b602c6895e7dcd9c1744a0de4625d4c626442ff1','6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'),
 ('/WINNT.1/DRIVER~1/I386/SP4.CAB',R/'installer-v18/sp4-rebuild/rebuilt/SP4.CAB','367b8329e6c821991007902ea97f6be171ccc308ca7b49959cdb3fc304823d46','79bf8f1666e13942abd82a62d6b6522225e99582d87af3c7f0d4f5908875112d')]
 fs=FAT16(SRC)
 assert b'GUI mode Setup has finished' in fs.content('/WINNT.1/SETUPACT.LOG')
 for path,file,newhash,oldhash in inputs:
  assert sha(file)==newhash
  assert hashlib.sha256(fs.content(path)).hexdigest()==oldhash
 original_files={p:hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files if '/CATROOT/' in p or p.endswith(('/SETUPACT.LOG','/SETUPERR.LOG'))}
 fs.close()
 iso=R.parent/'Windows 2000 - 386 installer v18 experimental.iso'
 assert sha(iso)==summary['iso_sha256']
 sourcehash=sha(SRC)
 out=R/'reports'/('v18-resume-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'));out.mkdir()
 assert shutil.disk_usage(R).free>128*1024**2
 backup=out/'fresh-v18-disk-before-resume.zip'
 print('Preserving fresh v18 disk as compressed backup...',flush=True)
 with zipfile.ZipFile(backup,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:z.write(DST,DST.name)
 with zipfile.ZipFile(backup) as z:assert z.testzip() is None
 for item in [VM/'86box.cfg',VM/'boot-cd-386.img',R/'reports/iteration18-vm.json']:shutil.copy2(item,out/item.name)
 shutil.copytree(VM/'nvr',out/'nvr')
 stopped()
 print('Copying preserved v17 installation into v18 disk...',flush=True)
 with SRC.open('rb') as a,DST.open('r+b') as b:
  b.seek(0);shutil.copyfileobj(a,b,1<<20);b.truncate(SRC.stat().st_size)
 assert sha(DST)==sourcehash
 stopped();ranges=[];changes=[]
 for path,file,_,_ in inputs:
  rr,change=replace_existing(DST,path,file.read_bytes());ranges+=rr;changes.append(change)
 merged=[]
 for a,b in sorted(ranges):
  if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
  else:merged.append((a,b))
 pos=0
 with SRC.open('rb') as a,DST.open('rb') as b:
  for start,end in merged+[(SRC.stat().st_size,SRC.stat().st_size)]:
   a.seek(pos);b.seek(pos);remaining=start-pos
   while remaining:
    n=min(remaining,1<<20);assert a.read(n)==b.read(n),f'Unrelated bytes changed at {a.tell()-n:#x}';remaining-=n
   pos=end
 assert sha(SRC)==sourcehash
 check=FAT16(DST)
 for p,h in original_files.items():assert hashlib.sha256(check.content(p)).hexdigest()==h
 check.close()
 for p in (OLD/'nvr').glob('*.nvr'):shutil.copy2(p,VM/'nvr'/p.name)
 shutil.copy2(OLD/'boot-cd-386.img',VM/'boot-cd-386.img')
 boot=VM/'boot-cd-386.img';bf=FAT16(boot);menu=bf.content('/MENU.LST');bootini=bf.content('/BOOT.INI');bf.close()
 assert b'chainloader +1' in menu and b'\\WINNT.1' in bootini
 replace_fat_file(boot,'/MENU.LST',re.sub(rb'Windows 2000 v\d+',b'Windows 2000 v18',menu))
 cfg=(OLD/'86box.cfg').read_text().replace('windows2000-v17-2gb.img',DST.name).replace('Windows 2000 - 386 installer v17 experimental.iso',iso.name)
 cfg='\n'.join('uuid = '+str(uuid.uuid4()) if l.startswith('uuid = ') else l for l in cfg.splitlines())+'\n'
 assert 'v17' not in cfg
 (VM/'86box.cfg').write_text(cfg)
 report=dict(utc=datetime.now(timezone.utc).isoformat(),vm=str(VM),source_vm=str(OLD),source_disk=str(SRC),source_disk_sha256=sourcehash,disk=str(DST),disk_sha256=sha(DST),iso=str(iso),iso_sha256=sha(iso),disk_created_blank=False,resumed_existing_installation=True,replacements=changes,all_unrelated_bytes_unchanged=True,catalogs_and_logs_preserved=True,source_v17_unchanged=True,fresh_v18_backup=str(backup),source_setup_finished=True,boot_observed=False,installation_complete=False,report_dir=str(out))
 (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
 (R/'reports/iteration18-vm.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
