"""Read-lock source v26; patch only a unique disposable full-disk copy."""
import ctypes as C,ctypes.wintypes as W,msvcrt,os,shutil,json,hashlib,struct,sys
from pathlib import Path
import direct_386_backend as d
from prepare_resumed_v18 import replace_existing,FAT16
from build_v21_input_storage import add_file
R=d.R;O=R/'reports/reuse-v43/windows-boot';VM=O/'vm';SRC=R/'vm/windows2000-386-v26/windows2000-v26-2gb.img'

def digest(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    O.mkdir(exist_ok=True);VM.mkdir(exist_ok=True);assert not (O/'plan.json').exists();disk=VM/'disk.img'
    assert shutil.disk_usage(VM).free>SRC.stat().st_size+2*(1<<30)
    probe=R/'reports/reuse-v43/B43PROBE.EXE';assert probe.is_file();p=d.pefile.PE(str(probe));assert p.FILE_HEADER.Machine==0x14c and p.OPTIONAL_HEADER.Subsystem==2
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    # Share READ only: fail if any writer already has this disk open, and block
    # new emulator writers during the copy. No process is closed or reopened.
    handle=k.CreateFileW(str(SRC),0x80000000,1,None,3,0,None)
    if handle==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    with os.fdopen(fd,'rb') as source:
        before=hashlib.file_digest(source,'sha256').hexdigest();source.seek(0)
        if not disk.exists():
            with disk.open('xb') as target:shutil.copyfileobj(source,target,8<<20)
        assert digest(disk)==before
    print('Source read-locked and full copy hash verified',flush=True)
    m=json.loads((R/'installer-v43/encodings.json').read_text());fs=FAT16(disk);sysdir='/WINNT.1/SYSTEM32/'
    oldk=d.pefile.PE(data=fs.content(sysdir+'KERNEL32.DLL'));slot=oldk.get_data(0xb5e8,19)[10]
    k32=next(row for row in m['modules'] if row['module']=='kernel32.dll' and bytes.fromhex(next(x for x in row['selected'] if x['kind']=='exchange_function')['window_bytes'])[10]==slot)
    payloads={'NTOSKRNL.EXE':R/'installer-v41/ntoskrnl.exe','NTDLL.DLL':Path(m['ntdll_selection']['path']),'KERNEL32.DLL':Path(k32['path'])}
    for row in m['modules']:
        if row['module']!='kernel32.dll':payloads[row['module'].upper()]=Path(row['path'])
    graphics=json.loads((R/'installer-v41/graphics.json').read_text())
    for row in graphics['modules']:payloads[row['module'].upper()]=Path(row['path'])
    targets=[];missing=[]
    for name,payload in payloads.items():
        paths=[path for path in fs.files if path.startswith(sysdir) and path.rsplit('/',1)[-1]==name and (path.count('/')==3 or '/DLLCACHE/' in path or '/DRIVERS/' in path)]
        if not paths:
            assert name=='NTOSKRNL.EXE',(name,'not installed')
            missing.append(sysdir+name)
        for path in paths:targets.append((path,payload))
    fs.close();changes=[]
    for path,payload in targets:
        _,change=replace_existing(disk,path,payload.read_bytes());changes.append(change)
    for path in missing:
        payload=payloads[path.rsplit('/',1)[-1]];add_file(disk,path,payload.read_bytes());changes.append(dict(path=path,action='Added kernel missing from source WINNT.1, disposable copy only',after_sha256=d.sha(payload.read_bytes())))
    startup='/DOCUME~1/ALLUSE~1.1/STARTM~1/PROGRAMS/STARTUP/B43PROBE.EXE'
    add_file(disk,startup,probe.read_bytes());assert digest(SRC)==before
    (VM/'nvr').mkdir(exist_ok=True);shutil.copyfile(R/'vm/windows2000-386-v26/nvr/c747.nvr',VM/'nvr/c747.nvr')
    iso=R.parent/'Windows 2000 - 386 installer v43 experimental.iso';assert iso.is_file()
    cfg=f'''[General]
confirm_exit = 0
confirm_reset = 0
vid_renderer = qt_software
sound_gain = -100

[Machine]
cpu_family = am386dx
cpu_multi = 1
cpu_speed = 40000000
cpu_use_dynarec = 0
fpu_type = 387
machine = c747
mem_size = 32768
time_sync = local

[Video]
gfxcard = cl_gd5434_isa

[Input devices]
keyboard_type = keyboard_at
mouse_type = none

[Hard disk controllers]
hdc = ide_isa_2ch

[Hard disks]
hdd_01_fn = {disk.as_posix()}
hdd_01_ide_channel = 0:0
hdd_01_parameters = 63, 16, 4390, 0, ide
hdd_01_speed = ramdisk

[Floppy and CD-ROM drives]
fdd_01_type = none
fdd_02_type = none
cdrom_01_ide_channel = 1:0
cdrom_01_image_path = {iso.as_posix()}
cdrom_01_parameters = 0, atapi
cdrom_01_speed = 24
'''
    (VM/'86box.cfg').write_text(cfg);(O/'global.cfg').write_text('[Emulator]\nvmm_disabled = 1\nconfirm_exit = 0\nconfirm_reset = 0\n')
    report=dict(status='DISPOSABLE_BOOT_COPY_PREPARED',source_disk=str(SRC),source_disk_sha256=before,disk=str(disk),patched_copy_sha256=digest(disk),changes=changes,
        source_unchanged=True,source_missing_files=missing,unmodified_source_boot_not_claimed=True,source_writers_excluded_during_copy=True,vm=str(VM),config=str(VM/'86box.cfg'),iso=str(iso),startup_probe=startup,
        exe=str(R/'emulator52/86Box.exe'),exe_sha256=digest(R/'emulator52/86Box.exe'),roms=str(R.parent/'nt4-386-audit/emulator52/roms'),
        CPU='Am386DX40',MHz=40,hidden_desktop_required=True,guest_RAM_MiB=32,production_VM_opened=False,production_VM_modified=False)
    (O/'plan.json').write_text(json.dumps(report,indent=2)+'\n');print('Prepared disposable Windows boot,',len(changes),'payload copies',flush=True)

if __name__=='__main__':main()
