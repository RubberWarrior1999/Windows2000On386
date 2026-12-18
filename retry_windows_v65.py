"""Reuse the stopped private clone; preserve r1 evidence and expose loader stages."""
import argparse,subprocess,hashlib
from dxt_windows_v65 import LAB,VM,install,FAT16,D
from dxt_v65 import *
def build():
    text=(LAB/'workload.c').read_text();apis={'OLE32.DLL':['CoInitialize','CoUninitialize','CLSIDFromString'],'ADVAPI32.DLL':['RegOpenKeyExA','RegEnumKeyExA','RegQueryValueExA','RegCloseKey']};decl=[];setup=[]
    text=text.replace('CharLowerBuffA(provider,lstrlenA(provider))','lower(provider)')
    text=text.replace('static HANDLE out;','static void lower(char*p){for(;*p;p++)if(*p>=65&&*p<=90)*p+=32;}\nstatic HANDLE out;')
    for dll,names in apis.items():
        setup.append('{ HMODULE module=LoadLibraryA("'+dll+'");text("LOAD '+dll+' ");hex((DWORD)module);text("\\r\\n");FlushFileBuffers(out);if(!module)goto done;')
        for api in names:
            text=text.replace(api+'(','p'+api+'(');decl.append('static __typeof__(&'+api+') p'+api+';')
            setup.append('p'+api+'=(__typeof__(&'+api+'))GetProcAddress(module,"'+api+'");if(!p'+api+'){text("MISSING '+api+'\\r\\n");goto done;}')
        setup.append('}')
    text=text.replace('static HANDLE out;','\n'.join(decl)+'\nstatic HANDLE out;')
    text=text.replace('hr=pCoInitialize(0);',''.join(setup)+'hr=pCoInitialize(0);')
    c=LAB/'workload-r2.c';c.write_text(text);compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';exe=LAB/'B43R2.EXE'
    args=[str(compiler),'-march=i386','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-luuid','-lkernel32'];result=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert result.returncode==0,result.stderr
    pe=D.pefile.PE(str(exe));imports=[d.dll.decode() for d in pe.DIRECTORY_ENTRY_IMPORT];assert imports==['KERNEL32.dll'] or [s.upper() for s in imports]==['KERNEL32.DLL']
    save('Windows/r2-build.json',dict(exe_sha256=sha(exe),source_sha256=sha(c),imports=imports,reason='Expose dynamic OLE/registry load stages after the first log write; does not yet establish why r1 stalled'))
    print('r2 kernel-only bootstrap compiled')
def prepare_run():
    from storage_v65 import monitor
    status=monitor();assert status['free_bytes']>=35*2**30 and status['session_logical_bytes']+(64<<20)<5_000_000_000,'Storage policy defers VM work'
    assert (O/'timing/math-results.json').exists(),'Wait until queued ROM tests have finished; one VM at a time'
    assert (LAB/'guest-log.json').exists() and (LAB/'run/result.json').exists()
    before=digest_disk(VM/'disk.img');fs=FAT16(VM/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));old=fs.content(startup);assert hashlib.sha256(old).hexdigest()==read(LAB/'instrumentation.json')['exe_sha256']
    finally:fs.close()
    change=install(VM/'disk.img',startup,(LAB/'B43R2.EXE').read_bytes());save('Windows/r2-reuse.json',dict(private_disk_before_sha256=before,private_disk_source='Windows/clone.json',change=change,new_full_disk=False,prior_executable_preserved=str(LAB/'B43PROBE.EXE'),r1_evidence_preserved=True))
    from boot_profiles_v58 import run as private
    case=LAB/'run-r2';case.mkdir(exist_ok=False);private(case,VM,'v65-dxt-joint-COM-r2',1500,900)
    fs=FAT16(VM/'disk.img')
    try:log=fs.content('/DXT65.TXT').decode(errors='replace') if '/DXT65.TXT' in fs.files else None
    finally:fs.close()
    save('Windows/guest-log-r2.json',dict(log=log,completed=bool(log and 'COMPLETE' in log),new_frequency_certificate=False));print('r2 complete',bool(log and 'COMPLETE' in log))
def digest_disk(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run']);a=p.parse_args();build() if a.action=='build' else prepare_run()
