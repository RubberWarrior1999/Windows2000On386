"""Concurrent GDI/COW stress and real command-line application tests, CRT free."""
import json,hashlib
from perf_storage_v59 import R,OUT,sha
from build_checkpoint_probes_v58 import build

EXTRA=r'''
static volatile LONG running=1,total;static HANDLE workerThreads[2],cowMap;static DWORD counts[2],errors[2];
static LONG (WINAPI *atomic_cas)(volatile LONG*,LONG,LONG);static LONG (WINAPI *atomic_inc)(volatile LONG*);static LONG (WINAPI *atomic_exchange)(volatile LONG*,LONG);
static DWORD WINAPI stress_worker(void *arg){DWORD id=(DWORD)arg,n=0;BYTE value=(BYTE)(0x31+id);volatile BYTE *v=(volatile BYTE*)MapViewOfFile(cowMap,FILE_MAP_COPY,0,0,4096);if(!v){errors[id]=1;return 1;}
 while(InterlockedCompareExchange(&running,1,1)){v[0]=value;v[4095]=(BYTE)~value;InterlockedIncrement(&total);n++;Sleep(1);if(v[0]!=value||v[4095]!=(BYTE)~value){errors[id]=2;break;}}
 counts[id]=n;if(!UnmapViewOfFile((void*)v))errors[id]=3;return errors[id];}
static void begin_stress(void){char p[]="C:\B59COW.BIN",win[260];BYTE seed[4096];DWORD i,w;HANDLE file;
 GetWindowsDirectoryA(win,260);p[0]=win[0];for(i=0;i<4096;i++)seed[i]=0x5a;
 file=CreateFileA(p,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(file==INVALID_HANDLE_VALUE||!WriteFile(file,seed,4096,&w,0)||w!=4096)fail("STRESS_FILE");
 cowMap=CreateFileMappingA(file,0,PAGE_WRITECOPY,0,4096,0);CloseHandle(file);if(!cowMap)fail("STRESS_MAP");
 for(i=0;i<2;i++){workerThreads[i]=CreateThread(0,0,stress_worker,(void*)i,0,0);if(!workerThreads[i])fail("STRESS_THREAD");}out("CONCURRENT COW WORKERS STARTED\r\n");}
static void end_stress(void){DWORD status,i,code,w;char p[]="C:\B59COW.BIN",win[260];BYTE check[4096];HANDLE file;
 InterlockedExchange(&running,0);status=WaitForMultipleObjects(2,workerThreads,TRUE,300000);if(status>=WAIT_OBJECT_0+2)fail("STRESS_WAIT");
 for(i=0;i<2;i++){if(!GetExitCodeThread(workerThreads[i],&code)||code||errors[i]||!counts[i])fail("STRESS_EXIT");CloseHandle(workerThreads[i]);}
 if((DWORD)total!=counts[0]+counts[1])fail("STRESS_COUNTER");CloseHandle(cowMap);GetWindowsDirectoryA(win,260);p[0]=win[0];file=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
 if(file==INVALID_HANDLE_VALUE||!ReadFile(file,check,4096,&w,0)||w!=4096)fail("STRESS_READ");CloseHandle(file);for(i=0;i<4096;i++)if(check[i]!=0x5a)fail("STRESS_COW_FILE_CHANGED");
 out("CONCURRENT_COW_INTERLOCKED PASS COUNTS=");number(counts[0]);out(",");number(counts[1]);out("\r\n");}
static void extended_apps(void){char win[260],system[260],line[1024],input[]="C:\B59IN.TXT",sorted[]="C:\B59SORT.TXT",copy[]="C:\B59COPY.TXT",log[]="C:\B59APP.TXT",buf[128];const char *expected="alpha\r\nbeta\r\ngamma\r\n";STARTUPINFOA si;PROCESS_INFORMATION pi;HANDLE f;DWORD i,j,w,n,status,code,start;BYTE *zero;
 GetWindowsDirectoryA(win,260);GetSystemDirectoryA(system,260);input[0]=sorted[0]=copy[0]=log[0]=win[0];logfd=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(80);out("BEGIN V59 APPLICATIONS\r\n");
 f=CreateFileA(input,GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE||!WriteFile(f,"beta\r\nalpha\r\ngamma\r\n",20,&w,0)||w!=20)fail("APP_INPUT");CloseHandle(f);
 for(j=0;j<2;j++){lstrcpyA(line,system);lstrcatA(line,"\\cmd.exe /c ");if(j==0){lstrcatA(line,"sort < ");lstrcatA(line,input);lstrcatA(line," > ");lstrcatA(line,sorted);}else{lstrcatA(line,"copy /b ");lstrcatA(line,sorted);lstrcatA(line," ");lstrcatA(line,copy);lstrcatA(line," > NUL");}
 zero=(BYTE*)&si;for(i=0;i<sizeof(si);i++)zero[i]=0;zero=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)zero[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;start=GetTickCount();if(!CreateProcessA(0,line,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi))fail("APP_CREATE");
 do{status=WaitForSingleObject(pi.hProcess,10000);}while(status==WAIT_TIMEOUT&&GetTickCount()-start<600000);if(status!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)fail("APP_EXIT");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 f=CreateFileA(j?copy:sorted,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE||!ReadFile(f,buf,128,&n,0)||n!=20)fail("APP_OUTPUT_SIZE");CloseHandle(f);for(i=0;i<20;i++)if(buf[i]!=expected[i])fail("APP_OUTPUT_CONTENT");out(j?"COPY APPLICATION PASS\r\n":"SORT APPLICATION PASS\r\n");}
 out("END V59 APPLICATIONS PASS\r\n");CloseHandle(logfd);}
'''

def main():
    folder=OUT/'probe';folder.mkdir(parents=True,exist_ok=True);assert not (folder/'probe.exe').exists()
    if (folder/'probe.c').exists():(folder/'probe.c').rename(folder/'probe-precompile-fix.c')
    old=R/'reports/performance-v58/load-child-r2/probe.c';source=old.read_text();source=source[:source.index('\n#define WIN32_LEAN_AND_MEAN',source.index('void WINAPI start'))]
    source=source.replace('static void child_all(void);','').replace('void WINAPI start(void){',EXTRA+'\nvoid WINAPI start(void){')
    source=source.replace('B58LOD.TXT','B59LOAD.TXT').replace('V58 SUSTAINED LOAD','V59 COMBINED LOAD').replace('180000','300000')
    source=source.replace('start=GetTickCount();round=0;', 'begin_stress();start=GetTickCount();round=0;')
    source=source.replace('out("LOAD_ROUNDS=");','end_stress();out("LOAD_ROUNDS=");')
    source=source.replace('child_all();ExitProcess(0);','extended_apps();ExitProcess(0);')
    source=source.replace('C:'+chr(92)+'B59','C:'+chr(92)*2+'B59')
    source=source.replace('BYTE seed[4096];','static BYTE seed[4096];').replace('BYTE check[4096];','static BYTE check[4096];')
    source=source.replace('InterlockedCompareExchange(&running','atomic_cas(&running').replace('InterlockedIncrement(&total)','atomic_inc(&total)').replace('InterlockedExchange(&running','atomic_exchange(&running')
    source=source.replace('GetWindowsDirectoryA(win,260);p[0]=win[0];for(i=0;', 'atomic_cas=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedCompareExchange");atomic_inc=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedIncrement");atomic_exchange=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedExchange");if(!atomic_cas||!atomic_inc||!atomic_exchange)fail("ATOMIC_EXPORTS");GetWindowsDirectoryA(win,260);p[0]=win[0];for(i=0;')
    # The standalone C fragment is raw Python text: turn its intentional log
    # escapes into C escapes (not literal backslash characters in guest logs).
    source=source.replace('\\\\r\\\\n','\\r\\n')
    p=folder/'probe.c';p.write_text(source);manifest=build(p,folder/'probe.exe',['-lkernel32','-lgdi32','-luser32']);manifest.update(source_v58_SHA256=sha(old),guest_load_ms=300000,threads=2,concurrent_private_COW_views=True,real_applications=['SORT.EXE via CMD','CMD COPY /B'],ISO_modified=False)
    (folder/'manifest.json').write_text(json.dumps(manifest,indent=2));print(json.dumps(manifest,indent=2),flush=True)

if __name__=='__main__':main()
