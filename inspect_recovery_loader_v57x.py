from recover_windows_v57x import FAT16,VM,O,R
import json,struct
fs=FAT16(VM/'boot.img')
for name in ['/MENU.LST','/BOOT.INI']:
    if name in fs.files:print(name,fs.content(name).decode('ascii',errors='replace'))
fs.close()
raw=(R/'reports/v57x-recovery-cpu2/guest-ram.bin').read_bytes()
print('RAM markers',[(s.decode(),raw.find(s)) for s in [b'GRUB4DOS',b'Windows 2000',b'NTLDR',b'Press F1']])
print('BDA',raw[0x400:0x480].hex());print('STACK',raw[0xdd8:0xe10].hex())
