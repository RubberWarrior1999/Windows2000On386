/* Passive, source-published baseline validation. No kernel or DLL patching. */
#define start unused_io_entry
#include "guest_storage_integrity_v66.c"
#undef start
#include "native_boot_check_v66.h"
volatile DWORD v66_baseline[32];
volatile DWORD v67_ready[4];
volatile DWORD v67_diagnostic[64];
DWORD v67_stress_rows[48][32];
static HMODULE v67_stock_modules[2];
typedef unsigned (__cdecl *CONTROL)(unsigned,unsigned);
#define modules v67_stock_modules
#define v66_rows v67_stress_rows
#include "stability_remainder_v67.h"
#undef v66_rows
#undef modules
#include "reference_math_v67.h"
#include "remainder_api_v67.h"
static BOOL privilege(void){HANDLE t;TOKEN_PRIVILEGES p;BOOL ok;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&t))return FALSE;p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(t);return FALSE;}p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(t,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(t);return ok;}
static void marker_name(char *p,DWORD n){p[0]=drive;p[1]=':';p[2]='\\';p[3]='B';p[4]='6';p[5]='7';p[6]='H';p[7]='0';p[8]='0';p[9]='0'+n;p[10]='.';p[11]='B';p[12]='I';p[13]='N';p[14]=0;}
static void graphics(void){HDC screen=GetDC(0),a=0,b=0;HBITMAP x=0,y=0,oa=0,ob=0;DWORD i,j;BOOL ok=TRUE;
 if(!screen){failures++;return;}a=CreateCompatibleDC(screen);b=CreateCompatibleDC(screen);x=CreateCompatibleBitmap(screen,32,32);y=CreateCompatibleBitmap(screen,32,32);
 if(!a||!b||!x||!y){failures++;goto done;}oa=SelectObject(a,x);ob=SelectObject(b,y);
 if(!BitBlt(b,0,0,32,32,screen,64,64,SRCCOPY))ok=FALSE;
 for(j=0;j<32;j++)for(i=0;i<32;i++)if(SetPixel(a,i,j,(i^j)&1?0xffffff:0)==CLR_INVALID)ok=FALSE;
 if(!BitBlt(screen,64,64,32,32,a,0,0,SRCCOPY)||!GdiFlush())ok=FALSE;
 for(j=0;j<32;j++)for(i=0;i<32;i++)if(GetPixel(screen,64+i,64+j)!=(((i^j)&1)?0xffffff:0))ok=FALSE;
 if(!BitBlt(screen,64,64,32,32,b,0,0,SRCCOPY)||!GdiFlush())ok=FALSE;
done:if(oa)SelectObject(a,oa);if(ob)SelectObject(b,ob);if(x)DeleteObject(x);if(y)DeleteObject(y);if(a)DeleteDC(a);if(b)DeleteDC(b);ReleaseDC(0,screen);v66_baseline[12]=ok;if(!ok)failures++;
}
static void reference_pin(void){
 BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;MEMORYSTATUS ms;SYSTEM_INFO info;
 if(!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows))||!VirtualLock(v67_stress_rows,sizeof(v67_stress_rows))||!VirtualLock((void*)v67_diagnostic,sizeof(v67_diagnostic))){v66_baseline[14]=GetLastError();v66_baseline[15]++;failures++;}
 for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]=='.'&&s[j].Name[1]=='r'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;
 ms.dwLength=sizeof(ms);GlobalMemoryStatus(&ms);v67_diagnostic[3]=ms.dwAvailPhys;GetSystemInfo(&info);v67_diagnostic[62]=info.dwProcessorType;
}
void WINAPI start(void){char w[260],p[16];DWORD seq,n,id,mode,form,level,through,got,prior[32];HANDLE f;FILETIME c,e,k,u;static const DWORD sizes[4]={64,512,4096,16384},blocks[4]={320,48,8,2};
 GetWindowsDirectoryA(w,260);drive=w[0];if(!VirtualLock(v67_math_rows,sizeof(v67_math_rows)))failures++;reference_pin();SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();__asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
 for(seq=2;seq<=3;seq++){marker_name(p,seq);f=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE){if(GetLastError()!=ERROR_FILE_NOT_FOUND)failures++;break;}got=0;if(!ReadFile(f,prior,sizeof(prior),&got,0)||got!=sizeof(prior)||prior[0]!=0x66ba5001||prior[1]!=seq||prior[31]!=fnv((BYTE*)prior,124)||prior[3])failures++;CloseHandle(f);}
 if(seq>3)ExitProcess(81);v66_baseline[0]=0x66ba5001;v66_baseline[1]=seq;v66_baseline[2]=v66_phase[2];
 id=0;for(mode=0;mode<3;mode++)for(form=0;form<2;form++)for(level=0;level<4;level++)for(through=0;through<2;through++){
 DWORD*r=v66_rows[id];r[ID]=id;r[MODE]=mode;r[FORM]=form;r[REC_SIZE]=sizes[level];r[BLOCKS]=blocks[level];r[FLAGS]=through?FILE_FLAG_WRITE_THROUGH:0;r[FIRST_BAD_OFFSET]=0xffffffffu;name(p,id,form);f=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
 if(f==INVALID_HANDLE_VALUE){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;}else{r[REOPEN_BAD]=verify_open(f,r,id%16);CloseHandle(f);if(r[REOPEN_BAD])failures++;}r[COMPLETED]=1;r[RECORD_CRC]=fnv((BYTE*)r,124);v66_phase[8]=++id;}
 volume_check(26,FALSE);native_boot_check(TRUE);graphics();reference_threads();math_campaign();
 {DWORD j;for(j=0;j<48;j++){v67_stress_rows[j][0]=j;v67_stress_rows[j][31]=fnv((BYTE*)v67_stress_rows[j],124);}v67_diagnostic[63]=fnv((BYTE*)v67_diagnostic,252);}
 v66_phase[1]=1;v66_phase[7]=failures;v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=1;v67_ready[3]=1;Sleep(90000);v67_ready[3]=0;
 if(failures){privilege();ExitWindowsEx(EWX_SHUTDOWN,0);ExitProcess(97);}
 reference_file(seq);
 v67_stock_modules[0]=LoadLibraryA("msvcrt.dll");v67_stock_modules[1]=v67_stock_modules[0];if(!v67_stock_modules[0])failures++;else stability_campaign();
 {DWORD j;v67_stress_rows[0][28]=(DWORD)v67_stock_modules[0];for(j=0;j<48;j++){v67_stress_rows[j][0]=j;v67_stress_rows[j][31]=fnv((BYTE*)v67_stress_rows[j],124);}v67_diagnostic[63]=fnv((BYTE*)v67_diagnostic,252);}v66_baseline[13]=privilege();if(!v66_baseline[13])failures++;
 v66_baseline[3]=failures;v66_baseline[4]=v66_phase[5];v66_baseline[5]=v66_phase[6];v66_baseline[6]=GetTickCount();v66_baseline[7]=seq==2?EWX_REBOOT:EWX_SHUTDOWN;v66_baseline[8]=v66_maintenance[11];v66_baseline[9]=v66_maintenance[13];v66_baseline[10]=v66_phase[8];v66_baseline[31]=fnv((BYTE*)v66_baseline,124);
 marker_name(p,seq);f=CreateFileA(p,GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);if(f==INVALID_HANDLE_VALUE)failures++;else{got=0;if(!WriteFile(f,(void*)v66_baseline,sizeof(v66_baseline),&got,0)||got!=sizeof(v66_baseline)||!FlushFileBuffers(f))failures++;CloseHandle(f);}
 for(n=0;n<48;n++)v66_rows[n][RECORD_CRC]=fnv((BYTE*)v66_rows[n],124);
 v66_phase[1]=seq;v66_phase[7]=failures;v66_phase[15]=0x66ba5ead;
 v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=seq;v67_ready[3]=1;
 /* Keep the functional desktop available for a coherent host checkpoint. */
 Sleep(90000);v67_ready[3]=0;if(ExitWindowsEx(failures?EWX_SHUTDOWN:(seq==2?EWX_REBOOT:EWX_SHUTDOWN),0))ExitProcess(0);
 v66_phase[9]=GetLastError();v66_phase[15]=0x66bad008;for(;;)Sleep(1000);
}
