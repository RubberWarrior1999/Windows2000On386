"""Private directed COM workload with per-site/per-route counters, no shared tag."""
import argparse,inspect,struct,subprocess,shutil
from dxt_v65 import *
from dxt_shared_v61 import candidate
from pe_append_raw_v35 import Image,checksum
from prepare_movzx_windows_v47 import locked_copy,install,FAT16,digest
import build_user_atomics_v35 as B
import direct_386_backend as D
LAB=O/'Windows';VM=LAB/'vm'
def build():
    LAB.mkdir(exist_ok=True);inv,h,im,iat,identity,old,new=candidate();sites=sorted([s for s in inv['sites'] if s['helper']==h['id']],key=lambda s:s['rva']);image=Image(Path(im['path']).read_bytes());counts=image.reserve(110*4,4);regions=[]
    for n,site in enumerate(sites):
        at=image.start+D.align(len(image.blob),16);source=inspect.getsource(B.helper)
        source=source.replace("'native:','pop eax'",f"'native:','pushfd','lock inc dword ptr [eax+{counts+8*n}]','popfd','pop eax'")
        source=source.replace("'relay:',",f"'relay:','pushfd','lock inc dword ptr [eax+{counts+8*n+4}]','popfd',")
        assert source.count('lock inc')==2;ns=dict(B.__dict__);exec(compile(source,'v65-joint-counter','exec'),ns);body,_=ns['helper']('InterlockedIncrement',iat,at);assert image.add(body,16)==at;regions.append((at,body))
        image.patches.append((site['rva'],b'\xe8'+struct.pack('<i',at-site['rva']-5)+b'\x90'))
    blob=bytearray(image.finish());pe=D.pefile.PE(data=bytes(blob));retired=[]
    for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in b.entries:
            if e.type==3 and e.rva in {s['rva']+2 for s in sites}:struct.pack_into('<H',blob,e.struct.get_file_offset(),e.struct.Data&4095);retired.append(e.rva)
    struct.pack_into('<I',blob,pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),checksum(bytes(blob)));(LAB/'DXT65.DLL').write_bytes(blob)
    program=r'''#define COBJMACROS
#include <windows.h>
#include <objbase.h>
static HANDLE out;static HMODULE mod;
static void text(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(out,s,n,&w,0);}
static void hex(DWORD x){char s[10];unsigned i;s[0]='0';s[1]='x';for(i=0;i<8;i++)s[i+2]="0123456789abcdef"[(x>>(28-4*i))&15];DWORD w;WriteFile(out,s,10,&w,0);}
static void snapshot(const char*phase){unsigned i;text(phase);for(i=0;i<110;i++){text(" ");hex(((volatile DWORD*)((BYTE*)mod+COUNTS))[i]);}text("\r\n");FlushFileBuffers(out);}
typedef HRESULT (WINAPI *GETCLASS)(REFCLSID,REFIID,LPVOID*);
void WINAPI start(void){HKEY root,key;DWORD n=0,size,type,j,classes=0,objects=0;char sub[256],path[512],provider[1024],log[MAX_PATH];WCHAR wide[256];FILETIME ft;CLSID cls;IClassFactory*f;IUnknown*o,*q;HRESULT hr;GETCLASS get;
GetWindowsDirectoryA(log,MAX_PATH);log[3]=0;lstrcatA(log,"DXT65.TXT");out=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(out==INVALID_HANDLE_VALUE)ExitProcess(1);
text("DXT65 JOINT COM\r\n");hr=CoInitialize(0);text("COINIT ");hex(hr);text("\r\n");mod=LoadLibraryA("DXT65.DLL");if(!mod){text("LOAD_FAILED ");hex(GetLastError());goto done;}get=(GETCLASS)GetProcAddress(mod,"DllGetClassObject");if(!get)goto done;snapshot("BEFORE");
if(RegOpenKeyExA(HKEY_CLASSES_ROOT,"CLSID",0,KEY_READ,&root)!=ERROR_SUCCESS)goto done;
for(n=0;;n++){size=sizeof(sub);if(RegEnumKeyExA(root,n,sub,&size,0,0,0,&ft)!=ERROR_SUCCESS)break;lstrcpyA(path,sub);lstrcatA(path,"\\InprocServer32");if(RegOpenKeyExA(root,path,0,KEY_READ,&key)!=ERROR_SUCCESS)continue;size=sizeof(provider)-1;hr=RegQueryValueExA(key,0,0,&type,(BYTE*)provider,&size);RegCloseKey(key);if(hr!=ERROR_SUCCESS||size>=sizeof(provider))continue;provider[size]=0;CharLowerBuffA(provider,lstrlenA(provider));if(!strstr(provider,"dxtmsft.dll"))continue;
MultiByteToWideChar(CP_ACP,0,sub,-1,wide,256);if(FAILED(CLSIDFromString(wide,&cls)))continue;text("CLASS ");text(sub);text(" ");f=0;hr=get(&cls,&IID_IClassFactory,(void**)&f);hex(hr);text("\r\n");if(FAILED(hr)||!f)continue;classes++;
for(j=0;j<8;j++){o=0;hr=IClassFactory_CreateInstance(f,0,&IID_IUnknown,(void**)&o);if(FAILED(hr)||!o)break;q=0;hr=IUnknown_QueryInterface(o,&IID_IUnknown,(void**)&q);if(SUCCEEDED(hr)&&q)IUnknown_Release(q);IUnknown_AddRef(o);IUnknown_Release(o);IUnknown_Release(o);objects++;}IClassFactory_Release(f);snapshot("SNAPSHOT");}
RegCloseKey(root);snapshot("AFTER");text("CLASSES ");hex(classes);text(" OBJECTS ");hex(objects);text("\r\nCOMPLETE\r\n");FreeLibrary(mod);CoUninitialize();
done:FlushFileBuffers(out);CloseHandle(out);ExitProcess(0);}
'''.replace('COUNTS',str(counts))
    # Avoid CRT imports: a tiny substring routine suffices for registry filtering.
    program=program.replace('static HANDLE out;','static int contains(const char*a,const char*b){unsigned i,j;for(i=0;a[i];i++){for(j=0;b[j]&&a[i+j]==b[j];j++);if(!b[j])return 1;}return 0;}\nstatic HANDLE out;').replace('strstr(provider,"dxtmsft.dll")','contains(provider,"dxtmsft.dll")')
    c=LAB/'workload.c';c.write_text(program);compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';exe=LAB/'B43PROBE.EXE'
    args=[str(compiler),'-march=i386','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-lole32','-luuid','-ladvapi32','-luser32','-lkernel32'];q=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert q.returncode==0,q.stderr
    save('Windows/instrumentation.json',dict(source_image=im,source_sha256=im['image_sha256'],DLL_sha256=sha(LAB/'DXT65.DLL'),exe_sha256=sha(exe),counter_RVA=counts,sites=[dict(index=n,RVA=s['rva']) for n,s in enumerate(sites)],retired_relocations=retired,method='55 private helper copies, each owns its recognized/fallback counter. No shared current-consumer marker, no route inferred from marginals.',purpose='Directed COM coverage only; instrumentation adds accesses and is not a performance/integration variant'))
    print('Windows joint workload compiled',flush=True)
def prepare():
    source=R/'reports/performance-v59/windows/v62-native-resume/vm';VM.mkdir(parents=True,exist_ok=False);before=locked_copy(source/'disk.img',VM/'disk.img');assert before=='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3'
    shutil.copytree(source/'nvr',VM/'nvr');config=(source/'86box.cfg').read_text().replace('hdd_01_fn = disk.img','hdd_01_fn = '+(VM/'disk.img').as_posix());(VM/'86box.cfg').write_text(config)
    fs=FAT16(VM/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    changes=[install(VM/'disk.img',startup,(LAB/'B43PROBE.EXE').read_bytes()),install(VM/'disk.img','/WINNT.1/SYSTEM32/DXT65.DLL',(LAB/'DXT65.DLL').read_bytes())]
    save('Windows/clone.json',dict(source=str(source/'disk.img'),source_sha256=before,changes=changes,config=config,ISO_attached=False,original_DXTMSFT_replaced=False))
def run():
    from boot_profiles_v58 import run as private
    (LAB/'run').mkdir(exist_ok=True)
    private(LAB/'run',VM,'v65-dxt-joint-COM',1500,900)
    fs=FAT16(VM/'disk.img')
    try:log=fs.content('/DXT65.TXT').decode(errors='replace') if '/DXT65.TXT' in fs.files else None
    finally:fs.close()
    save('Windows/guest-log.json',dict(log=log,completed=bool(log and 'COMPLETE' in log),new_frequency_certificate=False))
    print('Windows COM log completed',bool(log and 'COMPLETE' in log),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','prepare','run']);a=p.parse_args();globals()[a.action]()
