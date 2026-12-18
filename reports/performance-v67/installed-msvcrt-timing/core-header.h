/* Exact installed MSVCRT: process-private hot bytes only, never patch live workers.
   This finite functional campaign contains no timing measurements. */
#include <windows.h>
#include "installed_msvcrt_bytes_v67.h"
volatile DWORD v66_phase[16],v67_ready[4];
DWORD v66_rows[48][32];
typedef unsigned (__cdecl *CONTROL)(unsigned,unsigned);
static BYTE *base;
static CONTROL api[2];
static DWORD failures,variant,live_workers;
static HANDLE journal=INVALID_HANDLE_VALUE;
static DWORD last_cw[4],last_sw[4];
static DWORD fnv(const BYTE*p,DWORD n){DWORD h=2166136261u;while(n--)h=(h^*p++)*16777619u;return h;}
static BOOL equal(const BYTE*a,const BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static void note(DWORD stage,DWORD test,DWORD a,DWORD b){DWORD r[32],i,n=0;for(i=0;i<32;i++)r[i]=0;
 r[0]=0x67c02201;r[1]=stage;r[2]=variant;r[3]=test;r[4]=a;r[5]=b;r[6]=failures;r[7]=GetTickCount();for(i=0;i<4;i++){r[8+i]=last_cw[i];r[12+i]=last_sw[i];}r[31]=fnv((BYTE*)r,124);
 if(journal==INVALID_HANDLE_VALUE||!WriteFile(journal,r,sizeof(r),&n,0)||n!=sizeof(r)||!FlushFileBuffers(journal))failures++;
}
static void checkpoint(DWORD phase){DWORD i;for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}
 v66_phase[7]=failures;v66_phase[1]=phase;v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;Sleep(45000);v67_ready[3]=0;
}
static BOOL image_bytes(DWORD target){return equal(base+0x1f14,target?installed_new:installed_old,115)&&equal(base+0x120b3,installed_cold,66);}
static BOOL patch(DWORD target){DWORD old,again,i;MEMORY_BASIC_INFORMATION q;
 if(live_workers||!image_bytes(variant))return FALSE;
 if(!VirtualQuery(base+0x1f14,&q,sizeof(q))||q.AllocationBase!=base||q.State!=MEM_COMMIT||q.Type!=MEM_IMAGE||q.Protect!=PAGE_EXECUTE_READ)return FALSE;
 if(!VirtualProtect(base+0x1000,4096,PAGE_EXECUTE_READWRITE,&old))return FALSE;
 for(i=0;i<115;i++)base[0x1f14+i]=target?installed_new[i]:installed_old[i];
 if(!VirtualProtect(base+0x1000,4096,old,&again)||!FlushInstructionCache(GetCurrentProcess(),base+0x1000,4096))return FALSE;
 variant=target;return old==PAGE_EXECUTE_READ&&image_bytes(target);
}
static BOOL privilege(void){HANDLE token;TOKEN_PRIVILEGES p;BOOL ok;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
 p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
 p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(token,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(token);return ok;
}
