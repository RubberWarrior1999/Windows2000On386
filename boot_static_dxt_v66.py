"""Read-only boot geometry/FAT and archived checkpoint-to-loader byte binding."""
from dxt_v66_common import *
import sys,struct,re,math
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16


def boot(path):
 fs=FAT16(path)
 try:
  mbr=fs.read(0,512);vbr=fs.read(fs.base,512);parts=[]
  for n in range(4):
   p=mbr[446+n*16:462+n*16];parts.append(dict(index=n,status=p[0],type=p[4],first_CHS=p[1:4].hex(),last_CHS=p[5:8].hex(),first_LBA=struct.unpack_from('<I',p,8)[0],sectors=struct.unpack_from('<I',p,12)[0]))
  files=[];raw={}
  paths=['/NTLDR','/NTDETECT.COM','/BOOT.INI','/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL']
  paths+=sorted(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
  for p in paths:
   if p not in fs.files:continue
   b=fs.content(p);e=fs.files[p];chain=fs.clusters(e['cluster']);assert len(b)==e['size']
   files.append(dict(path=p,size=len(b),sha256=hashlib.sha256(b).hexdigest(),clusters=chain,
    allocated_capacity=len(chain)*fs.spc*fs.bps,chain_covers_file=len(chain)*fs.spc*fs.bps>=e['size']))
   if p in ['/NTLDR','/NTDETECT.COM']:raw[p]=b
  fats=[fs.read(fs.base+(fs.res+i*fs.spf)*fs.bps,fs.spf*fs.bps)for i in range(fs.nf)]
  return dict(path=str(path),logical_bytes=path.stat().st_size,MBR_signature=mbr[-2:].hex(),VBR_signature=vbr[-2:].hex(),partitions=parts,
   MBR_sha256=hashlib.sha256(mbr).hexdigest(),VBR_sha256=hashlib.sha256(vbr).hexdigest(),prefix_to_partition_sha256=hashlib.sha256(fs.read(0,fs.base)).hexdigest(),
   BPB=dict(bytes_per_sector=fs.bps,sectors_per_cluster=fs.spc,reserved=fs.res,FATs=fs.nf,sectors_per_FAT=fs.spf,
    total_sectors=struct.unpack_from('<H',vbr,19)[0]or struct.unpack_from('<I',vbr,32)[0],
    sectors_per_track=struct.unpack_from('<H',vbr,24)[0],heads=struct.unpack_from('<H',vbr,26)[0],hidden_sectors=struct.unpack_from('<I',vbr,28)[0]),
   FATs_identical=all(f==fats[0]for f in fats),FAT_SHA256=[hashlib.sha256(f).hexdigest()for f in fats],boot_files=files,
   BOOT_INI=fs.content('/BOOT.INI').decode('ascii',errors='replace')),raw
 finally:fs.close()


def main():
 init();source,s=boot(RAW62);private,p=boot(PRIVATE);bindings=[]
 for label in ['v65-dxt-joint-COM','v65-dxt-joint-COM-r2','v65-dxt-joint-COM-r3']:
  for file in sorted((R/'reports'/label).glob('checkpoint-*.json')):
   j=read(file);cpu=j.get('emulator_CPU',{});pattern=bytes.fromhex(cpu.get('pc_bytes',''))
   if len(pattern)<16:continue
   hits=[]
   for name,raw in p.items():
    offset=raw.find(pattern)
    while offset>=0:hits.append(dict(file=name,file_offset=offset));offset=raw.find(pattern,offset+1)
   bindings.append(dict(checkpoint=str(file),checkpoint_sha256=sha(file),PC=cpu.get('pc'),CS_base=cpu.get('cs_base'),
    reported_CR0=cpu.get('cr0'),matches=hits,kernel_detected_by_old_heuristic=j.get('kernel_present'),
    CPU_field_offsets_not_yet_independently_requalified=True))
 nvrs=[]
 for path in (PRIVATE.parent/'nvr').glob('*'):
  other=RAW62.parent/'nvr'/path.name
  if other.exists():nvrs.append(dict(name=path.name,private_SHA256=sha(path),reference_SHA256=sha(other),same=sha(path)==sha(other)))
 report=dict(utc=utc(),source_sha256=sha(Path(__file__)),reference=source,private=private,archived_CPU_byte_bindings=bindings,NVR=nvrs,
  MBR_equal=source['MBR_sha256']==private['MBR_sha256'],VBR_equal=source['VBR_sha256']==private['VBR_sha256'],
  BOOT_INI_equal=source['BOOT_INI']==private['BOOT_INI'],
  kernel_absence_not_proved_by_narrow_prior_CR3_scan=True,RAW_reference_only_opened_rb=True,
  no_new_VM_RAM_disk=True,no_file_on_either_disk_modified=True,
  decision='Use exact byte matches and requalified CPU/loader observation before attributing failure to BIOS, storage or DXT65')
 save('boot/static-audit.json',report)
 print(json.dumps(dict(MBR_equal=report['MBR_equal'],VBR_equal=report['VBR_equal'],private_FATs_identical=private['FATs_identical'],
  private_BPB=private['BPB'],checkpoint_count=len(bindings),checkpoints_with_loader_matches=sum(bool(r['matches'])for r in bindings),
  sample_bindings=bindings[:3])),flush=True)


if __name__=='__main__':main()
