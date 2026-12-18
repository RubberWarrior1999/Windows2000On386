"""Absolute disk path and buffered diagnostic output, same existing private disk."""
import re,struct,subprocess
from dxt_windows_v65 import LAB,VM,FAT16,install,D,B
from dxt_v65 import *
def main():
    from storage_v65 import monitor
    budget=monitor();assert budget['free_bytes']>=35*2**30 and budget['session_logical_bytes']+(64<<20)<5_000_000_000
    text=(LAB/'workload-r2.c').read_text();oldtext='static void text(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(out,s,n,&w,0);}'
    newtext='static char logbuffer[4096];static DWORD logused;static void flushline(void){DWORD w;if(logused){WriteFile(out,logbuffer,logused,&w,0);logused=0;}} static void text(const char*s){while(*s){char c=*s++;logbuffer[logused++]=c;if(c==10||logused==4096)flushline();}}'
    assert oldtext in text;text=text.replace(oldtext,newtext)
    oldhex='static void hex(DWORD x){char s[10];unsigned i;s[0]=\'0\';s[1]=\'x\';for(i=0;i<8;i++)s[i+2]="0123456789abcdef"[(x>>(28-4*i))&15];DWORD w;WriteFile(out,s,10,&w,0);}'
    assert oldhex in text;text=text.replace(oldhex,'static void hex(DWORD x){char s[11];unsigned i;s[0]=\'0\';s[1]=\'x\';for(i=0;i<8;i++)s[i+2]="0123456789abcdef"[(x>>(28-4*i))&15];s[10]=0;text(s);}')
    meta=read(LAB/'instrumentation.json');pe=D.pefile.PE(str(LAB/'DXT65.DLL'));binding='static int binding(HMODULE m){unsigned i;BYTE*base=(BYTE*)m;'
    import inspect
    inv,h,im,iat,identity,old,new=__import__('dxt_shared_v61').candidate()
    for site in meta['sites']:
        patch=pe.get_data(site['RVA'],6);at=site['RVA']+5+struct.unpack_from('<i',patch,1)[0]
        # Inspect through the first RET imm16 of the straight-line tail; use
        # exact regenerated helper length from the same counter construction.
        n=site['index'];source=inspect.getsource(B.helper).replace("'native:','pop eax'",f"'native:','pushfd','lock inc dword ptr [eax+{meta['counter_RVA']+8*n}]','popfd','pop eax'").replace("'relay:',",f"'relay:','pushfd','lock inc dword ptr [eax+{meta['counter_RVA']+8*n+4}]','popfd',");ns=dict(B.__dict__);exec(source,ns);body,_=ns['helper']('InterlockedIncrement',iat,at);assert pe.get_data(at,len(body))==body
        for rva,raw in [(site['RVA'],patch),(at,body)]:binding+='{static const BYTE b[]={'+','.join(str(v) for v in raw)+'};for(i=0;i<sizeof(b);i++)if(base['+str(rva)+'+i]!=b[i])return 0;}'
    binding+='return 1;}'
    text=text.replace('typedef HRESULT (WINAPI *GETCLASS)',binding+'\ntypedef HRESULT (WINAPI *GETCLASS)')
    text=text.replace('if(!get)goto done;snapshot("BEFORE");','if(!get)goto done;text("MODULE ");hex((DWORD)mod);text("\\r\\n");if(!binding(mod)){text("BINDING_FAILED\\r\\n");goto done;}text("BINDING_PASS\\r\\n");snapshot("BEFORE");')
    text=text.replace('IClassFactory_Release(f);snapshot','text("CREATED ");hex(j);text(" LAST ");hex(hr);text("\\r\\n");IClassFactory_Release(f);snapshot').replace('done:FlushFileBuffers(out);','done:flushline();FlushFileBuffers(out);')
    c=LAB/'workload-r3.c';c.write_text(text);exe=LAB/'B43R3.EXE';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';p=subprocess.run([str(compiler),'-march=i386','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-luuid','-lkernel32'],capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    fs=FAT16(VM/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    change=install(VM/'disk.img',startup,exe.read_bytes());config=(VM/'86box.cfg').read_text();previous=config;config=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+(VM/'disk.img').as_posix(),config,flags=re.M);assert config!=previous;(VM/'86box.cfg').write_text(config)
    save('Windows/r3-repair.json',dict(executable_sha256=sha(exe),source_sha256=sha(c),change=change,config_before=previous,config_after=config,changes=['Restore explicit absolute private disk path after emulator saved a relative path','Buffer complete log lines, retaining FlushFileBuffers per snapshot','Verify all 55 live patched sites and helper bytes before counters'],hypothesis='Relative disk path plus launcher working-directory at emulator folder explains BIOS wait; controlled retry required',new_disk=False))
    from boot_profiles_v58 import run as private
    case=LAB/'run-r3';case.mkdir(exist_ok=False);private(case,VM,'v65-dxt-joint-COM-r3',1500,900)
    fs=FAT16(VM/'disk.img')
    try:log=fs.content('/DXT65.TXT').decode(errors='replace') if '/DXT65.TXT' in fs.files else None
    finally:fs.close()
    save('Windows/guest-log-r3.json',dict(log=log,completed=bool(log and 'COMPLETE' in log),binding_passed=bool(log and 'BINDING_PASS' in log)));print('r3 completed',bool(log and 'COMPLETE' in log),flush=True)
if __name__=='__main__':main()
