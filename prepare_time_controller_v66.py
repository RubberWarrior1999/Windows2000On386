"""Reuse the existing private disk after preserving complete R1 artifacts."""
import subprocess
from v66_common import *
from prepare_movzx_windows_v47 import install
from fat_owners_v66 import AuditFAT,audit

def build():
    original=(R/'native_batch_controller_v66.c').read_text();text=original.replace('const char*names[]={"RTL66.EXE","B66R4.EXE","B66MM.EXE"};','const char*names[]={"RTL66R2.EXE","RTL66R2-NOTIFY","RTL66R2-SERIAL"};')
    assert text!=original;text=text.replace('"BX66.PHS"','"BX67.PHS"').replace('"BX66CTL.TXT"','"BX67CTL.TXT"')
    text=text.replace('worker[MAX_PATH];HANDLE','worker[MAX_PATH],command[MAX_PATH+64];HANDLE');assert 'command[MAX_PATH+64]' in text
    text=text.replace('lstrcatA(worker,names[i]);','lstrcatA(worker,"RTL66R2.EXE");lstrcpyA(command,"\\\"");lstrcatA(command,worker);lstrcatA(command,"\\\"");if(i==1)lstrcatA(command," --notnotify");if(i==2)lstrcatA(command," --serial");')
    text=text.replace('CreateProcessA(worker,0,0,0,FALSE','CreateProcessA(worker,command,0,0,FALSE')
    folder=O/'Windows/native-Time-r2/controller';folder.mkdir(exist_ok=True);source=folder/'controller.c';source.write_text(text);exe=folder/'BX67CTL.EXE';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';p=subprocess.run([str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-o',str(exe),str(source),'-ladvapi32','-luser32','-lkernel32'],capture_output=True,text=True,creationflags=0x08000000);(folder/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr;save('Windows/native-Time-r2/controller/build.json',dict(source_SHA256=sha(source),exe_SHA256=sha(exe),contexts=['Normal thread notifications','Suppressed private alias notifications with entrypoint0/TLS0','Explicit serial-only evidence, cannot satisfy full admission'],source_previous=str(R/'native_batch_controller_v66.c')));print('R2 controller built',flush=True)

def prepare():
    assert read(R/'reports/v66-native-batch-r1/host-close.json')['process_exited'];fs=AuditFAT(PRIVATE)
    try:
        assert not audit(fs)['overlaps'];startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));assert '/BX67.PHS' not in fs.files;assert fs.content(startup)==(O/'Windows/native-batch/BX66CTL.EXE').read_bytes();assert hashlib.sha256(fs.content('/WINNT.1/TEMP/NT66.DLL')).hexdigest()==read(O/'Windows/native-Time-r2/build.json')['source_image_SHA256']
    finally:fs.close()
    abi=read(O/'Windows/native-Time-r2/compiled-ABI.json');assert abi['executable_SHA256']==sha(O/'Windows/native-Time-r2/RTL66.EXE')
    changes=[install(PRIVATE,startup,(O/'Windows/native-Time-r2/controller/BX67CTL.EXE').read_bytes()),install(PRIVATE,'/WINNT.1/TEMP/RTL66R2.EXE',(O/'Windows/native-Time-r2/RTL66.EXE').read_bytes())]
    fs=AuditFAT(PRIVATE)
    try:assert not audit(fs)['overlaps']
    finally:fs.close()
    save('Windows/native-Time-r2/controller/installation.json',dict(changes=changes,new_full_disk=False,reference_or_ISO_modified=False,optimization='Same single24-byte private NTDLL window; no new algorithm or system component patch'));print('R2 diagnostics installed in same private disk',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','prepare']);a=p.parse_args();globals()[a.action]()
