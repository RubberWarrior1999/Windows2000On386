"""R2 native regression: keep TF armed until the first source-module entry."""
import subprocess
from v66_common import *

def build():
    previous=R/'native_time_probe_r2_v66.c';text=previous.read_text();edits=[('static DWORD failures,logused,events,step_count,step_hits,debug_mode;','static DWORD failures,logused,events,step_count,step_hits,debug_mode,step_entered;'),('else if(c->Eip<(DWORD)module||c->Eip>=(DWORD)module+SOURCE_IMAGE_SIZE)c->EFlags&=~0x100;','else{if(c->Eip>=(DWORD)module&&c->Eip<(DWORD)module+SOURCE_IMAGE_SIZE)step_entered=1;else if(step_entered)c->EFlags&=~0x100;}'),('step_count=0;debug_mode=1;','step_count=0;step_entered=0;debug_mode=1;'),('"RTL66R2.TXT"','"RTL66R3.TXT"')]
    for a,b in edits:assert text.count(a)==1,a;text=text.replace(a,b)
    source=R/'native_time_probe_r3_v66.c';assert not source.exists();source.write_text(text);folder=O/'Windows/native-Time-r3';folder.mkdir(exist_ok=True)
    save('Windows/native-Time-r3/change-plan.json',dict(previous_source_SHA256=sha(previous),source_SHA256=sha(source),native_regressions=['R2: all4threads joined individually in each variant,512calls per thread,zero failures; WAIT_ALL3 is valid','R2: both original/candidate had one first-step event outside source module and zeroROI because handler clearedTF prematurely'],TF_change='KeepTF through wrapper prefix; mark first module entry; clearTF only after subsequent module exit',native_algorithm_changed=False,source_reference='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects'))
    import build_native_time_v66 as B
    B.FOLDER=folder;B.SOURCE_C=source;B.build();B.abi()
    controller=(O/'Windows/native-Time-r2/controller/controller.c').read_text().replace('"BX67.PHS"','"BX68.PHS"').replace('"BX67CTL.TXT"','"BX68CTL.TXT"').replace('"RTL66R2.EXE"','"RTL66R3.EXE"').replace('i<3','i<1')
    # Try the standard orderly system-shutdown API, with forceAppsClosed FALSE.
    assert controller.count('return ExitWindowsEx(flags,0);')==1
    controller=controller.replace('return ExitWindowsEx(flags,0);','return InitiateSystemShutdownA(0,0,0,FALSE,flags==EWX_REBOOT);')
    cfolder=folder/'controller';cfolder.mkdir(exist_ok=True);c=cfolder/'controller.c';c.write_text(controller);exe=cfolder/'BX68CTL.EXE';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';p=subprocess.run([str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-o',str(exe),str(c),'-ladvapi32','-luser32','-lkernel32'],capture_output=True,text=True,creationflags=0x08000000);(cfolder/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr
    save('Windows/native-Time-r3/controller/build.json',dict(source_SHA256=sha(c),exe_SHA256=sha(exe),force_apps_closed=False,shutdown_API='InitiateSystemShutdownA, local, timeout0, forceFALSE',purpose='One full standard-notification NTDLL component test; orderly reboot then next-startup orderly shutdown; no system component optimization'))
    print('NativeR3 TF fix and orderly nonforced shutdown controller built; ABI8 passed',flush=True)

def prepare():
    from prepare_movzx_windows_v47 import install
    from fat_owners_v66 import AuditFAT,audit
    assert read(R/'reports/v66-native-Time-r2/host-close.json')['process_exited'];fs=AuditFAT(PRIVATE)
    try:
        assert not audit(fs)['overlaps'];startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));assert '/BX68.PHS' not in fs.files;assert fs.content(startup)==(O/'Windows/native-Time-r2/controller/BX67CTL.EXE').read_bytes();assert hashlib.sha256(fs.content('/WINNT.1/TEMP/NT66.DLL')).hexdigest()==read(O/'Windows/native-Time-r3/build.json')['source_image_SHA256']
    finally:fs.close()
    exe=O/'Windows/native-Time-r3/RTL66.EXE';assert read(O/'Windows/native-Time-r3/compiled-ABI.json')['executable_SHA256']==sha(exe)
    changes=[install(PRIVATE,startup,(O/'Windows/native-Time-r3/controller/BX68CTL.EXE').read_bytes()),install(PRIVATE,'/WINNT.1/TEMP/RTL66R3.EXE',exe.read_bytes())]
    fs=AuditFAT(PRIVATE)
    try:assert not audit(fs)['overlaps']
    finally:fs.close()
    save('Windows/native-Time-r3/controller/installation.json',dict(changes=changes,fixture_exe_SHA256=sha(exe),source_image_SHA256=read(O/'Windows/native-Time-r3/build.json')['source_image_SHA256'],new_full_disk=False,system_components_modified=False,force_shutdown=False));print('R3 fixture installed after preserved R2',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','prepare'],default='build',nargs='?');a=p.parse_args();globals()[a.action]()
