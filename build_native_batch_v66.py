"""Compile and separately install one private batch; do not certify children."""
import subprocess
from v66_common import *
from prepare_movzx_windows_v47 import install
from fat_owners_v66 import AuditFAT,audit
import arithmetic100_v66 as A

def build():
    folder=O/'Windows/native-batch';folder.mkdir(exist_ok=True);compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';source=R/'native_batch_controller_v66.c';exe=folder/'BX66CTL.EXE'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-o',str(exe),str(source),'-ladvapi32','-luser32','-lkernel32'];p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);(folder/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr
    save('Windows/native-batch/build.json',dict(source_SHA256=sha(source),exe_SHA256=sha(exe),children=['RTL66.EXE','B66R4.EXE','B66MM.EXE'],ordering='One process completed before next; individual results reviewed independently; normal reboot then next-startup normal shutdown',experiment='One Server NTDLL private alias window only; no system code patched'))
    print('Batch lifecycle controller compiled',flush=True)

def install_batch():
    storage(extra=4<<20);fs=AuditFAT(PRIVATE)
    try:
        assert not audit(fs)['overlaps'];startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));assert any(d['path']=='/WINNT.1/TEMP' for d in fs.directories)
        assert '/BX66.PHS' not in fs.files;assert fs.content(startup)==(O/'Windows/native-COM/B66CTL.EXE').read_bytes()
    finally:fs.close()
    abi=read(O/'Windows/native-Time/compiled-ABI.json');assert abi['executable_SHA256']==sha(O/'Windows/native-Time/RTL66.EXE');assert sha(A.SOURCE)==A.SOURCE_SHA
    mm=R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency'
    files=[(startup,O/'Windows/native-batch/BX66CTL.EXE'),('/WINNT.1/TEMP/RTL66.EXE',O/'Windows/native-Time/RTL66.EXE'),('/WINNT.1/TEMP/NT66.DLL',A.SOURCE),('/WINNT.1/TEMP/B66R4.EXE',O/'Windows/COM-R4/B66R4.EXE'),('/WINNT.1/TEMP/B66MM.EXE',mm/'B43PROBE.EXE'),('/WINNT.1/TEMP/DXTMSFT.DLL',mm/'DXTMSFT.DLL')]
    changes=[]
    for path,source in files:changes.append(dict(path=path,source=str(source),SHA256=sha(source),change=install(PRIVATE,path,source.read_bytes())))
    fs=AuditFAT(PRIVATE)
    try:
        result=audit(fs);assert not result['overlaps']
        for row in changes:assert hashlib.sha256(fs.content(row['path'])).hexdigest()==row['SHA256']
    finally:fs.close()
    save('Windows/native-batch/installation.json',dict(files=changes,crosslinks_after=result['overlaps'],new_full_disk=False,system_NTDLL_untouched=True,system_DXTMSFT_untouched=True,strict_reference_untouched=True,source_Server2003_host_Windows2000=True))
    print('Private batch installed and every file hash checked',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','install_batch']);a=p.parse_args();globals()[a.action]()
