"""Prepare independent 86Box 5.2 VM; never changes existing VMs/media."""
from pathlib import Path
import sys,struct,shutil,json,hashlib,subprocess,uuid
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT.parent/'nt4-386-audit')]
import grub_386_atapi as grub
from inspect_installed_boot import FAT16
VM=ROOT/'vm/windows2000-386-v1'
APP=ROOT/'emulator52'
ISO=ROOT.parent/'Windows 2000 - 386 installer v1 experimental.iso'
SOURCE_APP=ROOT.parent/'nt4-386-audit/emulator52'
ROMS=SOURCE_APP/'roms'

def sha(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def replace_fat_file(path,name,payload):
 fs=FAT16(path);e=fs.files[name];clusterbytes=fs.spc*fs.bps
 clusters=fs.clusters(e['cluster']);assert len(payload)<=len(clusters)*clusterbytes
 original=path.read_bytes();b=bytearray(original)
 padded=payload.ljust(len(clusters)*clusterbytes,b'\0')
 for k,c in enumerate(clusters):
  at=fs.dataat+(c-2)*clusterbytes
  b[at:at+clusterbytes]=padded[k*clusterbytes:(k+1)*clusterbytes]
 struct.pack_into('<I',b,e['dir_offset']+28,len(payload));fs.close()
 assert b[:512]==original[:512]
 path.write_bytes(b)
 check=FAT16(path);assert check.content(name)==payload;check.close()

def main():
 assert ISO.is_file() and ROMS.is_dir()
 assert not VM.exists(),'Refusing to overwrite existing VM'
 media=json.loads((ROOT/'reports/iteration1-iso.json').read_text())
 assert sha(ISO)==media['output_sha256']
 VM.mkdir(parents=True);APP.mkdir(exist_ok=True)
 app_files=[]
 for file in SOURCE_APP.iterdir():
  if file.is_file() and file.suffix.lower() in ('.exe','.dll'):
   target=APP/file.name;assert not target.exists();shutil.copy2(file,target)
   app_files.append({'name':file.name,'sha256':sha(target)})
 (APP/'86box_global.cfg').write_text('[Emulator]\nvmm_disabled = 1\nconfirm_exit = 0\nconfirm_reset = 1\n',encoding='ascii')
 bootdisk=VM/'boot-cd-386.img'
 subprocess.run([sys.executable,str(ROOT.parent/'xp486-cpuid/make_cd_boot_disk.py'),str(bootdisk)],check=True)
 original=grub.SOURCE.read_bytes();assert hashlib.sha256(original).hexdigest()==grub.EXPECTED
 assert original[grub.CAVE:grub.CAVE+12]==bytes(12)
 assert original[grub.SITE:grub.SITE+8]==bytes.fromhex('660fca668916fa22')
 patched=bytearray(original);patched[grub.CAVE:grub.CAVE+len(grub.HELPER)]=grub.HELPER
 patched[grub.SITE:grub.SITE+3]=grub.PATCH
 cases,ops=grub.validate(original,patched)
 assert hashlib.sha256(patched).hexdigest()=='61cf773316e83f815566726dc6b134c49b543e074f09901d2d6af835757a9922'
 replace_fat_file(bootdisk,'/GRLDR',bytes(patched))
 menu=b'''timeout 5
default 0
title Windows 2000 v1 - 386 - El Torito CD
cdrom --init
map --hook
root (cd0)
chainloader (cd0)
boot
'''
 replace_fat_file(bootdisk,'/MENU.LST',menu)
 # Fresh blank install disk, 2016 MiB. BIOS CHS addressing above 1024 cylinders
 # is not established; early bootstrap does not depend on installing to it.
 disk=VM/'windows2000-v1-blank.img';diskbytes=512*63*16*4096
 with disk.open('xb') as f:f.truncate(diskbytes)
 with disk.open('rb') as f:assert f.read(4096)==bytes(4096)
 nvsource=ROOT.parent/'nt4-386-audit/vm/original-386/nvr/asus386.nvr'
 nvr=bytearray(nvsource.read_bytes());assert len(nvr)==128
 assert int.from_bytes(nvr[0x2e:0x30],'big')==sum(nvr[0x10:0x2e])&0xffff
 assert nvr[0x12]>>4==1 # Auxiliary boot disk remains BIOS type 1.
 nvr[0x12]=(nvr[0x12]&0xf0)|15;nvr[0x1a]=47
 struct.pack_into('<H',nvr,0x24,4096);nvr[0x26]=16
 struct.pack_into('<H',nvr,0x27,0xffff);nvr[0x29]=8
 struct.pack_into('<H',nvr,0x2a,4095);nvr[0x2c]=63
 nvr[0x2e:0x30]=(sum(nvr[0x10:0x2e])&0xffff).to_bytes(2,'big')
 (VM/'nvr').mkdir();(VM/'nvr/asus386.nvr').write_bytes(nvr)
 cfg=f'''[General]
confirm_exit = 0
sound_gain = -100
uuid = {uuid.uuid4()}
vid_renderer = qt_software

[Machine]
cpu_family = am386dx
cpu_multi = 1
cpu_speed = 40000000
cpu_use_dynarec = 0
fpu_type = 387
machine = asus386
mem_size = 32768
time_sync = disabled

[Video]
gfxcard = vga

[Input devices]
keyboard_type = keyboard_ps2
mouse_type = msserial

[Hard disks]
hdd_01_fn = boot-cd-386.img
hdd_01_ide_channel = 0:0
hdd_01_parameters = 17, 4, 306, 0, ide
hdd_01_speed = ramdisk
hdd_02_fn = windows2000-v1-blank.img
hdd_02_ide_channel = 0:1
hdd_02_parameters = 63, 16, 4096, 0, ide
hdd_02_speed = ramdisk

[Floppy and CD-ROM drives]
cdrom_01_ide_channel = 1:0
cdrom_01_image_path = {ISO.as_posix()}
cdrom_01_parameters = 0, atapi
cdrom_01_speed = 24
fdd_01_type = 35_2hd
fdd_02_type = none

[Storage controllers]
hdc_1 = ide_isa_2ch
'''
 (VM/'86box.cfg').write_text(cfg,encoding='utf-8')
 report={'date':'2026-10-07','vm':str(VM),'emulator':str(APP/'86Box.exe'),
  'rom_path':str(ROMS),'iso':str(ISO),'iso_sha256':media['output_sha256'],
  'cpu':'Am386DX','mhz':40,'fpu':'387','processors':1,'ram_mib':32,
  'dynarec':False,'board':'ASUS ISA-386C','video':'VGA ISA','storage':'IDE ISA',
  'disk_bytes':diskbytes,'disk_created_blank':True,'boot_disk_bytes':bootdisk.stat().st_size,
  'boot_disk_sha256':sha(bootdisk),'grldr_sha256':hashlib.sha256(patched).hexdigest(),
  'grub_atapi_semantic_cases':cases,'menu':menu.decode(),'emulator_files':app_files,
  'cmos_source':str(nvsource),'cmos_source_sha256':sha(nvsource),
  'cmos_private_copy':True,'cmos_checksum_valid':True,
  'bios_large_disk_status':'4096/16/63 configured; full BIOS capacity/translation and installation not yet validated',
  'roms_reused_readonly':True,'previous_vms_modified':False,'boot_observed':False}
 (ROOT/'reports/iteration1-vm.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps({k:report[k] for k in ('vm','emulator','cpu','mhz','ram_mib','disk_bytes','grub_atapi_semantic_cases')},indent=2))

if __name__=='__main__':main()
