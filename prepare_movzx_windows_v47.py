"""Private full disk copies and a classic loader disk; sources read-locked."""
import ctypes as C
import ctypes.wintypes as W
import hashlib
import json
import msvcrt
import os
import shutil
import subprocess
import sys
from pathlib import Path
import direct_386_backend as d
from prepare_resumed_v18 import FAT16,replace_existing
from build_v21_input_storage import add_file
ROOT=d.R/'reports/movzx-v47/windows'
NT4=d.R.parent/'nt4-386-audit'


def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def locked_copy(source,target):
    assert not target.exists() and source.resolve()!=target.resolve()
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    h=k.CreateFileW(str(source),0x80000000,1,None,3,0,None)
    if h==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
    with os.fdopen(fd,'rb') as f:
        before=hashlib.file_digest(f,'sha256').hexdigest();f.seek(0)
        with target.open('xb') as g:shutil.copyfileobj(f,g,8<<20)
        assert digest(target)==before
    return before


def install(disk,path,raw):
    f=FAT16(disk);exists=path in f.files;f.close()
    if exists:return replace_existing(disk,path,raw)[1]
    add_file(disk,path,raw);return dict(path=path,action='added',sha256=d.sha(raw))


def main():
    ROOT.mkdir(parents=True,exist_ok=True)
    m=json.loads((d.R/'installer-v47/movzx.json').read_text());nt=m['ntdll_selection']
    source=(d.R/'guest_movzx_probe_v47.c').read_text()
    for name,value in [('NTMODE',nt['mode_rva']),('STATERVA',m['state_rva']),('FLAGSRVA',m['flags_rva']),('STATUSRVA',m['status_rva'])]:source=source.replace(name,str(value))
    c=ROOT/'probe.c';c.write_text(source);exe=ROOT/'B47PROBE.EXE'
    compiler=d.R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-lkernel32']
    q=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert q.returncode==0,q.stderr
    SRC=d.R/'reports/reuse-v43/windows-boot/vm/disk.img'
    boot=NT4/'vm/arith-v23-v25bool386/boot-cd-classic.img'
    assert shutil.disk_usage(ROOT).free>6*SRC.stat().st_size
    profiles=[dict(name='386',machine='asus386',family='am386dx',speed=40000000,multi=1,fpu='387',nvr=NT4/'vm/arith-v23-v25bool386/nvr/asus386.nvr'),
              dict(name='486',machine='486sp3g',family='i486dx2',speed=66666666,multi=2,fpu='internal',nvr=None)]
    plans=[]
    for profile in profiles:
        vm=ROOT/profile['name'];vm.mkdir(exist_ok=True);disk=vm/'disk.img';loader=vm/'boot.img'
        print('Copying disposable Windows',profile['name'],flush=True);before=locked_copy(SRC,disk);bootbefore=locked_copy(boot,loader)
        changes=[]
        # Existing v44 policy disables the rejected generic XCHG selector.
        policy=json.loads((d.R/'installer-v44/exchange-policy.json').read_text())
        fs=FAT16(disk);current=fs.content('/WINNT.1/SYSTEM32/KERNEL32.DLL');cp=d.pefile.PE(data=current);slot=cp.get_data(0xb5e8,19)[10];fs.close()
        kernel=next(x for x in policy['modules'] if bytes.fromhex(x['selected'][0]['window_bytes'])[10]==slot)
        changes.append(install(disk,'/WINNT.1/SYSTEM32/KERNEL32.DLL',Path(kernel['path']).read_bytes()))
        # Remove the old benchmark from Startup by replacing its body. The
        # directory and existing entry remain; only this disposable disk changes.
        startup='/DOCUME~1/ALLUSE~1.1/STARTM~1/PROGRAMS/STARTUP/B43PROBE.EXE'
        changes.append(install(disk,startup,exe.read_bytes()))
        changes.append(install(disk,'/B47OLD.DLL',Path(m['source']).read_bytes()))
        changes.append(install(disk,'/B47NEW.DLL',Path(m['path']).read_bytes()))
        fs=FAT16(disk)
        for name in ['NTLDR','NTDETECT.COM']:
            changes.append(install(loader,'/'+name,fs.content('/'+name)))
        fs.close()
        ini=b'[boot loader]\r\ntimeout=0\r\ndefault=multi(0)disk(0)rdisk(1)partition(1)\\WINNT.1\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(1)partition(1)\\WINNT.1="Windows 2000 MOVZX v47 test" /fastdetect /sos\r\n'
        changes.append(install(loader,'/BOOT.INI',ini))
        (vm/'nvr').mkdir(exist_ok=True)
        if profile['nvr']:shutil.copyfile(profile['nvr'],vm/'nvr'/profile['nvr'].name)
        cfg=f'''[General]
confirm_exit = 0
vid_renderer = qt_software
sound_gain = -100
[Machine]
machine = {profile['machine']}
cpu_family = {profile['family']}
cpu_speed = {profile['speed']}
cpu_multi = {profile['multi']}
cpu_use_dynarec = 0
fpu_type = {profile['fpu']}
mem_size = 32768
time_sync = disabled
[Video]
gfxcard = vga
[Input devices]
keyboard_type = keyboard_ps2
mouse_type = none
[Storage controllers]
hdc_1 = ide_isa_2ch
[Hard disks]
hdd_01_fn = {loader.as_posix()}
hdd_01_ide_channel = 0:0
hdd_01_parameters = 17, 4, 306, 0, ide
hdd_01_speed = ramdisk
hdd_02_fn = {disk.as_posix()}
hdd_02_ide_channel = 0:1
hdd_02_parameters = 63, 16, 4390, 0, ide
hdd_02_speed = ramdisk
[Floppy and CD-ROM drives]
fdd_01_type = 35_2hd
fdd_02_type = none
'''
        (vm/'86box.cfg').write_text(cfg)
        assert digest(SRC)==before and digest(boot)==bootbefore
        plan=dict(profile=profile['name'],vm=str(vm),disk=str(disk),boot_disk=str(loader),source_disk=str(SRC),source_sha256=before,source_boot=str(boot),source_boot_sha256=bootbefore,
                  source_copies_hash_verified=True,changes=changes,source_disk_not_opened_by_emulator=True,
                  exe=str(NT4/'emulator52/86Box.exe'),exe_sha256=digest(NT4/'emulator52/86Box.exe'))
        (vm/'plan.json').write_text(json.dumps(plan,indent=2)+'\n');plans.append(plan)
    (ROOT/'plans.json').write_text(json.dumps(plans,indent=2)+'\n');print('Prepared two isolated Windows disks',flush=True)


if __name__=='__main__':main()
