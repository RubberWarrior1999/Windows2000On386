/* i386-only, no CRT, no windows. Runs only on a disposable Windows disk. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE logfd;
static void out(const char *s){DWORD n=0,k=0;while(s[n])++n;WriteFile(logfd,s,n,&k,0);FlushFileBuffers(logfd);}
static void number(DWORD v){char s[12];int i=0;do{s[i++]=(char)('0'+v%10);v/=10;}while(v);while(i--){char b[2]={s[i],0};out(b);}}
static void hexbytes(const BYTE *p,int n){static const char h[]="0123456789abcdef";while(n--){char b[3]={h[*p>>4],h[*p&15],0};out(b);++p;}}
typedef LONG (WINAPI *EX)(volatile LONG*,LONG);
typedef DWORD (WINAPI *FN)(DWORD);
static volatile DWORD consume;
static DWORD exbench(EX f,DWORD n){volatile LONG value=0;DWORD t=GetTickCount(),sum=0,i;for(i=0;i<n;++i)sum+=(DWORD)f(&value,(LONG)i);consume=sum;return GetTickCount()-t;}
static DWORD bitbench(FN f,DWORD n){DWORD t=GetTickCount(),sum=0,i;for(i=0;i<n;++i)sum+=f(i);consume=sum;return GetTickCount()-t;}
void WINAPI start(void){
    SYSTEM_INFO si;BYTE *nt,*k,*im,*wh,*memory;EX native;DWORD oldprotect;int rep;
    const BYTE oldbody[]={0x8b,0x4c,0x24,4,0x8b,0x54,0x24,8,0x89,0xd0,0x90,0x87,1,0x39,0xc0,0x90,0xc2,8,0};
    const BYTE newbody[]={0x8b,0x4c,0x24,4,0x8b,0x54,0x24,8,0x89,0xd0,0x90,0x87,0x41,0,0x39,0xc0,0xc2,8,0};
    const BYTE bitold[]={0x8b,0x44,0x24,4,0x25,0xff,0xff,0,0,0x25,0xff,0,0,0,0x39,0xd2,0xc2,4,0};
    const BYTE bitnew[]={0x8b,0x44,0x24,4,0x25,0xff,0,0,0,0x39,0xd2,0xc2,4,0};
    logfd=CreateFileA("C:\\B43BOOT.TXT",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(logfd==INVALID_HANDLE_VALUE)ExitProcess(1);
    out("BEGIN WINDOWS USER STARTUP\r\n");GetSystemInfo(&si);out("CPU_LEVEL=");number(si.wProcessorLevel);out("\r\nVERSION=");number(GetVersion());
    out("\r\nDESKTOP_HANDLE=");number((DWORD)(ULONG_PTR)GetDesktopWindow());out("\r\n");
    nt=(BYTE*)GetModuleHandleA("ntdll.dll");k=(BYTE*)GetModuleHandleA("kernel32.dll");
    if(!nt||!k){out("FAIL MODULES\r\n");ExitProcess(2);}out("NTDLL_MODE=");number(*(DWORD*)(nt+509756));out("\r\n");
    native=(EX)GetProcAddress((HMODULE)k,"InterlockedExchange");out("KERNEL32_EXCHANGE=");hexbytes((BYTE*)native,19);out("\r\n");
    {volatile LONG v=123;LONG before=native(&v,456);out("EXCHANGE_OLD=");number((DWORD)before);out(" NEW=");number((DWORD)v);out("\r\n");if(before!=123||v!=456)ExitProcess(3);}
    out("BEFORE LOAD IMM32\r\n");im=(BYTE*)LoadLibraryA("imm32.dll");out("IMM32=");number((DWORD)(ULONG_PTR)im);out("\r\n");
    if(im){out("IMM32_SITE=");hexbytes(im+0x7e2b,5);out("\r\n");}
    out("BEFORE LOAD WINHTTP\r\n");wh=(BYTE*)LoadLibraryA("winhttp.dll");out("WINHTTP=");number((DWORD)(ULONG_PTR)wh);out("\r\n");
    if(wh){static DWORD rvas[]={0x4208e,0x4253d,0x4862d,0x49fa1,0x4a810};int j;for(j=0;j<5;++j){out("WINHTTP_SITE=");number(rvas[j]);out(":");hexbytes(wh+rvas[j],j<2?4:5);out("\r\n");}}
    memory=(BYTE*)VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!memory){out("FAIL ALLOC\r\n");ExitProcess(4);}
    {unsigned i;for(i=0;i<sizeof(oldbody);++i)memory[0xe8+i]=oldbody[i];for(i=0;i<sizeof(newbody);++i)memory[0x1e8+i]=newbody[i];for(i=0;i<sizeof(bitold);++i)memory[0x2e8+i]=bitold[i];for(i=0;i<sizeof(bitnew);++i)memory[0x3e8+i]=bitnew[i];}
    if(!VirtualProtect(memory,4096,PAGE_EXECUTE_READ,&oldprotect)){out("FAIL PROTECT\r\n");ExitProcess(5);}FlushInstructionCache(GetCurrentProcess(),memory,4096);Sleep(3000);
    out("WINDOWS SYNTHETIC MICROBENCH N=4000000 MILLISECONDS\r\n");
    for(rep=0;rep<3;++rep){out("EX_OLD=");number(exbench((EX)(memory+0xe8),4000000));out(" EX_NEW=");number(exbench((EX)(memory+0x1e8),4000000));out("\r\nMASK_OLD=");number(bitbench((FN)(memory+0x2e8),4000000));out(" MASK_NEW=");number(bitbench((FN)(memory+0x3e8),4000000));out("\r\n");}
    out("END WINDOWS PROBE\r\n");CloseHandle(logfd);ExitProcess(0);
}
