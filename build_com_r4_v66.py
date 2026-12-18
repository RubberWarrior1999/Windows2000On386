"""Complete R3 attempt is retained; qualify every lifecycle operation in R4."""
import subprocess
from v66_common import *
import direct_386_backend as D

def main():
    storage(extra=1<<20);folder=O/'Windows/COM-R4';folder.mkdir(exist_ok=True)
    source=V65/'Windows/workload-r3.c';text=source.read_text();prefix=text.split('void WINAPI start(void)')[0]
    oldmain=text[text.index('void WINAPI start(void)'):];loads=oldmain[oldmain.index('{ HMODULE module=LoadLibraryA("OLE32.DLL")'):oldmain.index('hr=pCoInitialize(0);')]
    body=r'''
typedef HRESULT (WINAPI *CANUNLOAD)(void);
static DWORD failures;
static void failure(const char*s){failures++;text("FAIL ");text(s);text("\r\n");}
void WINAPI start(void){HKEY root=0,key;DWORD n=0,size,type,j,classes=0,objects=0,enumerated=0;LONG status;char sub[256],path[512],provider[1024],log[MAX_PATH],actual[MAX_PATH],wanted[MAX_PATH];WCHAR wide[256];FILETIME ft;CLSID cls;IClassFactory*f;IUnknown*o,*q;HRESULT hr;GETCLASS get;CANUNLOAD unload;int initialized=0;
GetWindowsDirectoryA(log,MAX_PATH);log[3]=0;lstrcatA(log,"DXT66R4.TXT");out=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(out==INVALID_HANDLE_VALUE)ExitProcess(1);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOOPENFILEERRORBOX|SEM_NOGPFAULTERRORBOX);
text("DXT66 R4 QUALIFIED COM LIFECYCLE\r\n");
LOADS
hr=pCoInitialize(0);text("COINIT ");hex(hr);text("\r\n");if(FAILED(hr)){failure("COINIT");goto done;}initialized=1;
GetSystemDirectoryA(wanted,MAX_PATH);lstrcatA(wanted,"\\DXT65.DLL");mod=LoadLibraryA(wanted);if(!mod){failure("LOAD");goto done;}
GetModuleFileNameA(mod,actual,MAX_PATH);text("MODULE ");hex((DWORD)mod);text(" PATH ");text(actual);text("\r\n");if(lstrcmpiA(actual,wanted)||!binding(mod)){failure("BINDING");goto done;}text("BINDING_PASS\r\n");
get=(GETCLASS)GetProcAddress(mod,"DllGetClassObject");unload=(CANUNLOAD)GetProcAddress(mod,"DllCanUnloadNow");if(!get||!unload){failure("EXPORTS");goto done;}snapshot("BEFORE");
if(pRegOpenKeyExA(HKEY_CLASSES_ROOT,"CLSID",0,KEY_READ,&root)!=ERROR_SUCCESS){failure("REG_OPEN");goto done;}
for(n=0;;n++){size=sizeof(sub);status=pRegEnumKeyExA(root,n,sub,&size,0,0,0,&ft);if(status!=ERROR_SUCCESS){text("ENUM_END ");hex(status);text("\r\n");if(status!=ERROR_NO_MORE_ITEMS)failure("REG_ENUM");else enumerated=1;break;}
lstrcpyA(path,sub);lstrcatA(path,"\\InprocServer32");if(pRegOpenKeyExA(root,path,0,KEY_READ,&key)!=ERROR_SUCCESS)continue;size=sizeof(provider)-1;status=pRegQueryValueExA(key,0,0,&type,(BYTE*)provider,&size);pRegCloseKey(key);if(status!=ERROR_SUCCESS||size>=sizeof(provider)||(type!=REG_SZ&&type!=REG_EXPAND_SZ))continue;provider[size]=0;lower(provider);if(!contains(provider,"dxtmsft.dll"))continue;
if(!MultiByteToWideChar(CP_ACP,0,sub,-1,wide,256)||FAILED(pCLSIDFromString(wide,&cls))){failure("CLSID_PARSE");continue;}
text("CLASS ");text(sub);text(" ");f=0;hr=get(&cls,&IID_IClassFactory,(void**)&f);hex(hr);text("\r\n");if(FAILED(hr)||!f){failure("FACTORY");continue;}classes++;
for(j=0;j<8;j++){o=0;hr=IClassFactory_CreateInstance(f,0,&IID_IUnknown,(void**)&o);text("OBJECT ");hex(j);text(" CREATE ");hex(hr);if(FAILED(hr)||!o){text("\r\n");failure("CREATE");break;}
q=0;hr=IUnknown_QueryInterface(o,&IID_IUnknown,(void**)&q);text(" QI ");hex(hr);text(" IDENTITY ");hex(q==o);if(FAILED(hr)||!q||q!=o)failure("QUERY_OR_IDENTITY");if(SUCCEEDED(hr)&&q){text(" Q_RELEASE ");hex(IUnknown_Release(q));}
text(" ADDREF ");hex(IUnknown_AddRef(o));text(" PAIR_RELEASE ");hex(IUnknown_Release(o));text(" FINAL_RELEASE ");hex(IUnknown_Release(o));text("\r\n");objects++;}
text("FACTORY_RELEASE ");hex(IClassFactory_Release(f));text("\r\n");snapshot("SNAPSHOT");}
pRegCloseKey(root);root=0;snapshot("AFTER");if(!classes||objects!=classes*8||!enumerated)failure("COUNTS_OR_ENUMERATION");text("CLASSES ");hex(classes);text(" OBJECTS ");hex(objects);text("\r\n");
pCoUninitialize();initialized=0;hr=unload();text("CAN_UNLOAD ");hex(hr);text("\r\n");if(hr==S_OK){FreeLibrary(mod);mod=0;}else text("MODULE_HELD_UNTIL_PROCESS_EXIT\r\n");
done:if(root)pRegCloseKey(root);if(initialized)pCoUninitialize();text("FAILURES ");hex(failures);text("\r\n");text(failures?"REJECTED\r\n":"COMPLETE\r\n");flushline();FlushFileBuffers(out);CloseHandle(out);ExitProcess(failures?3:0);}
'''.replace('LOADS',loads.replace('goto done;','{failure("DEPENDENCY");goto done;}'))
    c=folder/'workload-r4.c';c.write_text(prefix+body);compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';exe=folder/'B66R4.EXE'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-o',str(exe),str(c),'-luuid','-lkernel32'];p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);(folder/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr
    pe=D.pefile.PE(str(exe));save('Windows/COM-R4/build.json',dict(exe_SHA256=sha(exe),source_SHA256=sha(c),original_source_SHA256=sha(source),DLL_SHA256=sha(V65/'Windows/DXT65.DLL'),checks=['Every CreateInstance and QueryInterface HRESULT','IID_IUnknown pointer identity','Balanced QI/AddRef/Release and factory lifecycle','Exact provider and every instrumented site/helper byte','Registry enumeration terminates ERROR_NO_MORE_ITEMS','CoUninitialize; DllCanUnloadNow or retain until process exit'],refcounts_diagnostic_only=True,imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT},optimization=False))
    print('R4 compiled',exe.stat().st_size,flush=True)

if __name__=='__main__':main()
