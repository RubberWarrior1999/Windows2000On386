"""Compile a lifecycle controller; COM workload itself remains existing R3."""
import subprocess
from v66_common import *
import direct_386_backend as D
from prepare_movzx_windows_v47 import FAT16,install
from fat_owners_v66 import AuditFAT,audit

def build():
    storage(extra=1<<20);folder=O/'Windows/native-COM';folder.mkdir(parents=True,exist_ok=True);compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';source=R/'native_com_controller_v66.c';exe=folder/'B66CTL.EXE'
    p=subprocess.run([str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(source),'-ladvapi32','-luser32','-lkernel32'],capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    pe=D.pefile.PE(str(exe));save('Windows/native-COM/build.json',dict(controller_sha256=sha(exe),source_sha256=sha(source),COM_source=str(V65/'Windows/B43R3.EXE'),COM_sha256=sha(V65/'Windows/B43R3.EXE'),imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT},controller_is_instrumentation=True,optimization_integrated=False,policy='Execute existing R3 once; preserve its complete log; request normal Windows restart; prove startup on the next boot; request normal shutdown. No forced Windows shutdown or privilege bypass. Log structure does not certify every COM method.'))
    print('Native COM lifecycle controller built',exe.stat().st_size,flush=True)

def prepare():
    storage(extra=2<<20);fs=AuditFAT(PRIVATE)
    try:
        assert not audit(fs)['overlaps'],'Repair allocation before installing workload'
        startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));assert fs.content(startup)==(V65/'Windows/B43R3.EXE').read_bytes();assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/DXT65.DLL')).hexdigest()==sha(V65/'Windows/DXT65.DLL')
    finally:fs.close()
    changes=[install(PRIVATE,'/WINNT.1/SYSTEM32/B66COM.EXE',(V65/'Windows/B43R3.EXE').read_bytes()),install(PRIVATE,startup,(O/'Windows/native-COM/B66CTL.EXE').read_bytes())]
    fs=AuditFAT(PRIVATE)
    try:result=audit(fs);assert not result['overlaps']
    finally:fs.close()
    save('Windows/native-COM/installation.json',dict(changes=changes,crosslinks_after=result['overlaps'],source_DLL_unchanged=True,new_full_disk=False,component_optimization=False))
    print('Existing R3 installed behind native lifecycle controller',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','prepare']);a=p.parse_args();globals()[a.action]()
