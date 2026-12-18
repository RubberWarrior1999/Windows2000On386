/* CRT-free Windows 2000 lab probe; no UI, real system KERNEL32, one boot per arm. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE logfd;
static volatile LONG counter;
static LONG (WINAPI *increment_api)(volatile LONG*);
static LONG (WINAPI *compare_api)(volatile LONG*,LONG,LONG);
static char logpath[32]="C:\\B58APP.TXT", datapath[32]="C:\\B58DATA.BIN", cowpath[32]="C:\\B58COW.BIN";
static void out(const char *s){DWORD n=0,w;while(s[n])n++;if(!WriteFile(logfd,s,n,&w,0)||w!=n)ExitProcess(90);FlushFileBuffers(logfd);}
static void num(DWORD x){char b[20];DWORD n=0,i,w;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);for(i=0;i<n/2;i++){char c=b[i];b[i]=b[n-1-i];b[n-1-i]=c;}WriteFile(logfd,b,n,&w,0);}
static void fail(const char *s){out("FAIL ");out(s);out("\r\n");CloseHandle(logfd);ExitProcess(1);}
static DWORD WINAPI worker(void *unused){DWORD i;(void)unused;for(i=0;i<4000;i++)increment_api(&counter);return 0;}
typedef int (WINAPI *HEBREW_NUMBER)(DWORD,WCHAR*,DWORD);
struct record {DWORD input,result;WCHAR value[16];};
static struct record records[64];
void WINAPI start(void){
 char windir[260];HMODULE k;BYTE *site;HANDLE data,threads[2],file,map;DWORD i,j,n,w,beg,elapsed,old;HEBREW_NUMBER convert;WCHAR value[16];BYTE *page,*copy;BYTE seed[16],check[16];SYSTEMTIME st,back;FILETIME ft;MEMORY_BASIC_INFORMATION mbi;
 if(GetWindowsDirectoryA(windir,260)<3)ExitProcess(2);logpath[0]=datapath[0]=cowpath[0]=windir[0];
 logfd=CreateFileA(logpath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(3);
 out("BEGIN V58 APPLICATIONS\r\n");k=GetModuleHandleA("kernel32.dll");if(!k)fail("KERNEL32");
 site=(BYTE*)k+0x4d922;if(site[0]!=0x8b&&site[0]!=0x29)fail("SOURCE_SITE");out(site[0]==0x29?"ARM=B\r\n":"ARM=A\r\n");
 /* This exact source has ret 12 at 4da5b; arguments are number, output, capacity. */
 convert=(HEBREW_NUMBER)((BYTE*)k+0x4d866);data=CreateFileA(datapath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(data==INVALID_HANDLE_VALUE)fail("DATA");
 n=0;for(i=1;i<6000;i++){
   struct record *r=&records[n];r->input=i;for(j=0;j<16;j++)r->value[j]=0xa55a;
   r->result=convert(i,r->value,10);if(r->result!=1)fail("CONVERSION_RESULT");for(j=10;j<16;j++)if(r->value[j]!=0xa55a)fail("OUTPUT_BOUNDS");
   if(++n==64||i==5999){DWORD bytes=n*sizeof(struct record);if(!WriteFile(data,records,bytes,&w,0)||w!=bytes)fail("DATA_WRITE");n=0;}
 }
 FlushFileBuffers(data);CloseHandle(data);out("EXACT_HELPER_CASES=5999 PASS\r\n");
 beg=GetTickCount();for(j=0;j<10;j++)for(i=1;i<6000;i++)if(!convert(i,value,10))fail("TIMED_HELPER");elapsed=GetTickCount()-beg;out("HELPER_59990_CALLS_MS=");num(elapsed);out("\r\n");
 for(i=1601;i<=9999;i+=17){st.wDayOfWeek=0;st.wYear=(WORD)i;st.wMonth=(WORD)(1+i%12);st.wDay=(WORD)(1+i%28);st.wHour=(WORD)(i%24);st.wMinute=(WORD)(i%60);st.wSecond=(WORD)((i*7)%60);st.wMilliseconds=(WORD)(i%1000);
   if(!SystemTimeToFileTime(&st,&ft)||!FileTimeToSystemTime(&ft,&back))fail("TIME_API");if(st.wYear!=back.wYear||st.wMonth!=back.wMonth||st.wDay!=back.wDay||st.wHour!=back.wHour||st.wMinute!=back.wMinute||st.wSecond!=back.wSecond||st.wMilliseconds!=back.wMilliseconds)fail("TIME_ROUNDTRIP");}
 out("TIME_ROUNDTRIPS PASS\r\n");
 increment_api=(void*)GetProcAddress(k,"InterlockedIncrement");compare_api=(void*)GetProcAddress(k,"InterlockedCompareExchange");if(!increment_api||!compare_api)fail("ATOMIC_EXPORTS");
 threads[0]=CreateThread(0,0,worker,0,0,0);threads[1]=CreateThread(0,0,worker,0,0,0);if(!threads[0]||!threads[1])fail("THREAD_CREATE");{DWORD wait=WaitForMultipleObjects(2,threads,TRUE,60000),exit0,exit1;out("WAIT_ALL_STATUS=");num(wait);out("\r\n");if(wait>=WAIT_OBJECT_0+2)fail("THREAD_WAIT");if(!GetExitCodeThread(threads[0],&exit0)||!GetExitCodeThread(threads[1],&exit1)||exit0!=0||exit1!=0)fail("THREAD_EXIT");}CloseHandle(threads[0]);CloseHandle(threads[1]);if(counter!=8000||compare_api(&counter,9,8000)!=8000||counter!=9)fail("ATOMIC");out("CONCURRENCY PASS\r\n");
 page=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!page)fail("ALLOC");page[0]=93;if(!VirtualProtect(page,4096,PAGE_READONLY,&old)||!VirtualQuery(page,&mbi,sizeof(mbi))||mbi.Protect!=PAGE_READONLY||page[0]!=93)fail("PROTECT");if(!VirtualFree(page,0,MEM_RELEASE))fail("FREE");out("PERMISSIONS PASS\r\n");
 for(i=0;i<16;i++)seed[i]=(BYTE)i;file=CreateFileA(cowpath,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(file==INVALID_HANDLE_VALUE||!WriteFile(file,seed,16,&w,0)||w!=16)fail("COW_FILE");map=CreateFileMappingA(file,0,PAGE_WRITECOPY,0,16,0);if(!map)fail("COW_MAP");copy=MapViewOfFile(map,FILE_MAP_COPY,0,0,16);if(!copy)fail("COW_VIEW");copy[0]=99;if(copy[0]!=99)fail("COW_WRITE");UnmapViewOfFile(copy);CloseHandle(map);SetFilePointer(file,0,0,FILE_BEGIN);if(!ReadFile(file,check,16,&w,0)||w!=16)fail("COW_READ");for(i=0;i<16;i++)if(check[i]!=seed[i])fail("COW_INTEGRITY");CloseHandle(file);out("COW PASS\r\n");{STARTUPINFOA si;PROCESS_INFORMATION pi;char line[512],marker[64];DWORD n,code,got;HANDLE childlog;BYTE *zero=(BYTE*)&si;for(n=0;n<sizeof(si);n++)zero[n]=0;zero=(BYTE*)&pi;for(n=0;n<sizeof(pi);n++)zero[n]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 n=GetSystemDirectoryA(line,400);if(!n||n>=400)fail("CHILD_PATH");lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > C:\\B58CMD.TXT");if(!CreateProcessA(0,line,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi))fail("CHILD_START");if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)fail("CHILD_EXIT");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);childlog=CreateFileA("C:\\B58CMD.TXT",GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(childlog==INVALID_HANDLE_VALUE||!ReadFile(childlog,marker,64,&got,0)||got<12)fail("CHILD_LOG");for(n=0;n<12;n++)if(marker[n]!="V58_CHILD_OK"[n])fail("CHILD_CONTENT");CloseHandle(childlog);out("CMD_APPLICATION PASS\r\n");}
out("END V58 APPLICATIONS PASS\r\n");CloseHandle(logfd);ExitProcess(0);
}
