/* Windows 2000-compatible, CRT-free probe; disposable disk startup only. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE fd;
static void out(const char *s){DWORD n=0,k;while(s[n])n++;WriteFile(fd,s,n,&k,0);FlushFileBuffers(fd);}
static void number(DWORD x){char b[16];int n=0;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);while(n--){char c[2]={b[n],0};out(c);}}
static void bytes(const BYTE *p,int n){const char *h="0123456789abcdef";while(n--){char s[3]={h[*p>>4],h[*p&15],0};out(s);p++;}}
static void fail(const char *why){out("FAIL ");out(why);out(" ERROR=");number(GetLastError());out("\r\n");CloseHandle(fd);ExitProcess(1);}
static void rootpath(char *p,const char *name){char w[260];UINT n=GetWindowsDirectoryA(w,260);int i=0;if(n<3)ExitProcess(3);p[0]=w[0];p[1]=':';p[2]='\\';while(name[i]){p[i+3]=name[i];i++;}p[i+3]=0;}
typedef unsigned (__cdecl *CONVERT)(unsigned);
typedef unsigned (__cdecl *CONTROL)(unsigned,unsigned);
void WINAPI start(void){
 char log[260],oldpath[260],newpath[260];SYSTEM_INFO si;HMODULE old,newer,nt,k;BYTE *site;DWORD mode,i,expect,oldprot,newprot;MEMORY_BASIC_INFORMATION a,b;
 rootpath(log,"B47LOG.TXT");fd=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(fd==INVALID_HANDLE_VALUE)ExitProcess(2);
 out("BEGIN WINDOWS2000 MOVZX V47\r\nVERSION=");number(GetVersion());GetSystemInfo(&si);out(" CPU_LEVEL=");number(si.wProcessorLevel);out(" CPUS=");number(si.dwNumberOfProcessors);out("\r\n");
 nt=GetModuleHandleA("ntdll.dll");k=GetModuleHandleA("kernel32.dll");if(!nt||!k)fail("MODULES");
 mode=*(DWORD*)((BYTE*)nt+509756);out("NTDLL_MODE=");number(mode);out("\r\n");
 {BYTE *ex=(BYTE*)GetProcAddress(k,"InterlockedExchange");out("EXCHANGE=");bytes(ex,19);out("\r\n");if(ex[8]!=0x8b||ex[9]!=1||ex[11]!=15||ex[12]!=0xb1)fail("EXCHANGE_NOT_ORIGINAL");}
 rootpath(oldpath,"B47OLD.DLL");rootpath(newpath,"B47NEW.DLL");out("LOADING REFERENCE\r\n");old=LoadLibraryA(oldpath);if(!old)fail("LOAD_REFERENCE");out("LOADING CANDIDATE\r\n");newer=LoadLibraryA(newpath);if(!newer)fail("LOAD_CANDIDATE");
 site=(BYTE*)newer+0x4119;expect=si.wProcessorLevel==3&&si.dwNumberOfProcessors==1;
 out("SITE=");bytes(site,3);out(" STATE=");number(*(DWORD*)((BYTE*)newer+284944));out(" SELECTED=");number(*(BYTE*)((BYTE*)newer+284952));out(" STATUS=");number(*(DWORD*)((BYTE*)newer+284948));out("\r\n");
 if(expect){if(mode!=3||site[0]!=15||site[1]!=0xb7||site[2]!=0xca)fail("386_SELECTION");}
 else if(site[0]!=0x66||site[1]!=0x8b||site[2]!=0xca)fail("NATIVE_ROUTE_CHANGED");
 if(!VirtualQuery((BYTE*)old+0x4119,&a,sizeof(a))||!VirtualQuery(site,&b,sizeof(b)))fail("VIRTUALQUERY");oldprot=a.Protect;newprot=b.Protect;
 out("TEXT_PROTECTION_REFERENCE=");number(oldprot);out(" CANDIDATE=");number(newprot);out("\r\n");if(oldprot!=newprot)fail("PROTECTION_NOT_RESTORED");
 {CONVERT x=(CONVERT)((BYTE*)old+0x40dc),y=(CONVERT)((BYTE*)newer+0x40dc);
  for(i=0;i<65536;i++)if(x(i)!=y(i))fail("CONTROL_WORD_CONVERSION");out("CONTROL_WORD_CASES=65536 PASS\r\n");}
 {CONTROL x=(CONTROL)GetProcAddress(old,"_control87"),y=(CONTROL)GetProcAddress(newer,"_control87");WORD cw;unsigned rx,ry;
  if(!x||!y)fail("EXPORT");__asm__ volatile("fnstcw %0":"=m"(cw));
  for(i=0;i<16;i++){unsigned value=((i&3)<<8)|((i>>2)<<16);__asm__ volatile("fldcw %0"::"m"(cw));rx=x(value,0x30300);__asm__ volatile("fldcw %0"::"m"(cw));ry=y(value,0x30300);if(rx!=ry)fail("CONTROL87_EXPORT");}
  __asm__ volatile("fldcw %0"::"m"(cw));out("CONTROL87_EXPORT_CASES=16 PASS\r\n");}
 FreeLibrary(newer);FreeLibrary(old);out("END WINDOWS2000 MOVZX V47 PASS\r\n");CloseHandle(fd);ExitProcess(0);
}
