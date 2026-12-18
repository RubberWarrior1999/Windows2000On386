"""Explicit TF rearm, raw prefix observations and independent debug/timing gates."""
import subprocess
from v66_common import *

def build():
    previous=R/'native_time_probe_r3_v66.c';text=previous.read_text();edits=[('else{if(c->Eip>=(DWORD)module&&c->Eip<(DWORD)module+SOURCE_IMAGE_SIZE)step_entered=1;else if(step_entered)c->EFlags&=~0x100;}','else{if(c->Eip>=(DWORD)module&&c->Eip<(DWORD)module+SOURCE_IMAGE_SIZE){step_entered=1;c->EFlags|=0x100;}else if(step_entered)c->EFlags&=~0x100;else c->EFlags|=0x100;}'),('else{failures++;c->EFlags&=~0x100;}','else{failures++;c->EFlags&=~0x100;debug_mode=0;return 0;}'),('concurrent_tests();if(failures)goto restore;stepping_tests();if(failures)goto restore;hardware_tests();if(failures)goto restore;perf_tests();','concurrent_tests();if(failures)goto restore;perf_tests();if(failures)goto restore;stepping_tests();hardware_tests();'),('"RTL66R3.TXT"','"RTL66R4.TXT"'),('text("STEP variant ");hex(variant);','for(i=0;i<step_count&&i<4;i++){text("STEP_PREFIX RVA ");hex(step_rvas[i]);text(" DR6 ");hex(step_dr6[i]);text(" DR7 ");hex(step_dr7[i]);text(" EFLAGS ");hex(step_flags[i]);text("\\r\\n");}text("STEP variant ");hex(variant);')]
    for a,b in edits:assert text.count(a)==1,a;text=text.replace(a,b)
    source=R/'native_time_probe_r4_v66.c';assert not source.exists();source.write_text(text);folder=O/'Windows/native-Time-r4';folder.mkdir(exist_ok=True);save('Windows/native-Time-r4/change-plan.json',dict(source_SHA256=sha(source),previous_source_SHA256=sha(previous),reason='R3 keptTF unchanged on first wrapper exception; now explicitly rearmTF in continuation context and log first4raw events; bounded4096events. Independent AA/AB timing and hardware breakpoints execute even if TF test fails.',algorithm_or_window_changed=False,force_shutdown=False))
    import build_native_time_v66 as B
    B.FOLDER=folder;B.SOURCE_C=source;B.build();B.abi()
    oldcontroller=O/'Windows/native-Time-r3/controller/controller.c';text=oldcontroller.read_text().replace('"BX68.PHS"','"BX69.PHS"').replace('"BX68CTL.TXT"','"BX69CTL.TXT"').replace('"RTL66R3.EXE"','"RTL66R4.EXE"');cfolder=folder/'controller';cfolder.mkdir(exist_ok=True);c=cfolder/'controller.c';c.write_text(text);exe=cfolder/'BX69CTL.EXE';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';p=subprocess.run([str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-o',str(exe),str(c),'-ladvapi32','-luser32','-lkernel32'],capture_output=True,text=True,creationflags=0x08000000);(cfolder/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr;save('Windows/native-Time-r4/controller/build.json',dict(source_SHA256=sha(c),exe_SHA256=sha(exe),shutdown='InitiateSystemShutdownA forceFALSE'));print('R4 explicit TF continuation and independent controls built; ABI8 passed',flush=True)

def prepare():
    from prepare_movzx_windows_v47 import install
    from fat_owners_v66 import AuditFAT,audit
    assert read(R/'reports/v66-native-Time-r3/host-close.json')['process_exited'];fs=AuditFAT(PRIVATE)
    try:
        assert not audit(fs)['overlaps'];startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));assert '/BX69.PHS' not in fs.files;assert fs.content(startup)==(O/'Windows/native-Time-r3/controller/BX68CTL.EXE').read_bytes()
    finally:fs.close()
    exe=O/'Windows/native-Time-r4/RTL66.EXE';assert read(O/'Windows/native-Time-r4/compiled-ABI.json')['executable_SHA256']==sha(exe);changes=[install(PRIVATE,startup,(O/'Windows/native-Time-r4/controller/BX69CTL.EXE').read_bytes()),install(PRIVATE,'/WINNT.1/TEMP/RTL66R4.EXE',exe.read_bytes())]
    fs=AuditFAT(PRIVATE)
    try:assert not audit(fs)['overlaps']
    finally:fs.close()
    save('Windows/native-Time-r4/controller/installation.json',dict(changes=changes,fixture_exe_SHA256=sha(exe),system_components_modified=False,new_full_disk=False));print('R4 installed in existing private slot',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','prepare']);a=p.parse_args();globals()[a.action]()
