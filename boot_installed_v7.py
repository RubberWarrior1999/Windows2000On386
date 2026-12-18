"""Offline boot-menu correction; preserve checkpoint and every non-menu byte."""
from pathlib import Path
import sys, shutil, struct, hashlib, json, subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
vm=R/'vm/windows2000-386-v7'
# Disk writes are permitted only with this private emulator stopped.
check=subprocess.run(['powershell','-NoProfile','-Command',
 "Get-CimInstance Win32_Process -Filter \"Name='86Box.exe'\" | ForEach-Object { $_.ExecutablePath; $_.CommandLine }"],capture_output=True,text=True,check=True)
assert str(R/'emulator52/86Box.exe').lower() not in check.stdout.lower()
assert 'windows2000-386-v7' not in check.stdout.lower()
out=R/'reports/v7-installed-boot-correction'
out.mkdir()
disk=vm/'boot-cd-386.img'
backup=out/'boot-cd-386.before.img'
shutil.copy2(disk,backup)
main=vm/'windows2000-v7-2gb.img'
shutil.copy2(main,out/main.name)
sha=lambda b:hashlib.sha256(b).hexdigest()
fs=FAT16(disk)
before={n:sha(fs.content(n)) for n in fs.files}
assert before['/MENU.LST']=='3811562b290cf62f1fca4b4701f7083f495917a4c46e815fade97836120bfaa6'
assert b'\\WINNT.1' in fs.content('/BOOT.INI')
assert '/NTLDR' in fs.files and b'NTLDR' in fs.read(fs.base,512)
menu=b'''timeout 3
default 0
title Windows 2000 v7 - installed system - second phase
root (hd0,0)
chainloader +1
boot

title Windows 2000 v7 - CD installer
cdrom --init
map --hook
root (cd0)
chainloader (cd0)/I386/SETUPLDR.BIN
boot
'''
entry=fs.files['/MENU.LST']; clusterbytes=fs.spc*fs.bps
clusters=fs.clusters(entry['cluster'])
assert len(menu)<=len(clusters)*clusterbytes
original=disk.read_bytes(); updated=bytearray(original); allowed=bytearray(len(original))
payload=menu.ljust(len(clusters)*clusterbytes,b'\0')
for k,c in enumerate(clusters):
 at=fs.dataat+(c-2)*clusterbytes
 updated[at:at+clusterbytes]=payload[k*clusterbytes:(k+1)*clusterbytes]
 allowed[at:at+clusterbytes]=b'\1'*clusterbytes
at=entry['dir_offset']+28
struct.pack_into('<I',updated,at,len(menu));allowed[at:at+4]=b'\1'*4
assert all(a==b or allowed[i] for i,(a,b) in enumerate(zip(original,updated)))
fs.close();disk.write_bytes(updated)
fs=FAT16(disk)
assert fs.content('/MENU.LST')==menu
assert {n:sha(fs.content(n)) for n in fs.files if n!='/MENU.LST'}=={n:h for n,h in before.items() if n!='/MENU.LST'}
fs.close()
report=dict(backup=str(backup),main_checkpoint=str(out/main.name),before_sha256=sha(original),after_sha256=sha(updated),menu=menu.decode(),non_menu_bytes_preserved=True,other_files_preserved=True,main_disk_modified=False,iso_kept_mounted=True)
(out/'verification.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
