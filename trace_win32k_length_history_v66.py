"""Read historical file metadata through verified CAS chunks, never materialize disks."""
import hashlib,json,struct
from audit_guest_log_perf_v65 import CAS
from recover_windows_v57x import FAT16
from perf_storage_v59 import OUT as STORE
from storage_budget_v66 import OUT

def main():
 rows=[]
 for label in ['v62-native-resume','v66-io-run02','v66-io-control-run03','v66-io-reboot-hal-high','v66-io-persistence-r5-boot-animation','v66-io-persistence-r6','v66-msvcrt-r5-run01','v66-io-r7-warm-bios','v66-io-r7-cold-bounded']:
  manifest=STORE/(label+'-disk-CAS.json')
  if not manifest.exists():continue
  stream=CAS(manifest);base=struct.unpack_from('<I',stream.read(0,512),454)[0]*512;b=stream.read(base,512);bps=struct.unpack_from('<H',b,11)[0];spc=b[13];res=struct.unpack_from('<H',b,14)[0];nf=b[16];entries=struct.unpack_from('<H',b,17)[0];spf=struct.unpack_from('<H',b,22)[0];rootat=base+(res+nf*spf)*bps;root=stream.read(rootat,entries*32);dataat=rootat+((entries*32+bps-1)//bps)*bps;view=FAT16.__new__(FAT16)
  for key,value in dict(base=base,bps=bps,spc=spc,res=res,nf=nf,entries=entries,spf=spf,fat=stream.read(base+res*bps,spf*bps),rootat=rootat,dataat=dataat,files={},read=stream.read).items():setattr(view,key,value)
  view.walk(root,rootat);name='/WINNT.1/SYSTEM32/WIN32K.SYS';raw=view.content(name);rows.append(dict(label=label,manifest=str(manifest),disk_SHA256=stream.record['SHA256'],file_bytes=len(raw),file_SHA256=hashlib.sha256(raw).hexdigest(),verified_CAS_chunks=len(stream.verified),full_RAW_created=False));print(label,len(raw),rows[-1]['file_SHA256'],flush=True)
 (OUT/'original-boot/win32k-length-history.json').write_text(json.dumps(rows,indent=2))
if __name__=='__main__':main()
