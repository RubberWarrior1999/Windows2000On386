/* Bounded public GetDateFormatW comparison of the two existing candidates.
   Only the owned process's image mapping changes; never patch with a live worker. */
#include <windows.h>
volatile DWORD v66_phase[16],v67_ready[4];
DWORD v66_rows[48][32];
static BYTE *base;
static DWORD failures,variant,tid,step_slot;
static volatile DWORD progress[3][32];
static WCHAR expected[38][256];
static DWORD returns[38],errors[38];
static HANDLE journal=INVALID_HANDLE_VALUE;
static const BYTE old10[]={0x8b,0xd0,0x6b,0xd2,0xf6,0x03,0xda,0x48,0x83,0xf8,0x08};
static const BYTE new10[]={0x29,0xda,0x8d,0x1c,0x13,0x83,0xe8,0x01,0x83,0xf8,0x08};
static const BYTE old100[]={0x8b,0xc8,0x6b,0xc9,0x9c,0x03,0xd9,0x83,0xf8,0x03};
static const BYTE new100[]={0x89,0xd1,0x29,0xd9,0x8d,0x5a,0x00,0x83,0xf8,0x03};
static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static BOOL equal(const BYTE*a,const BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static void note(DWORD stage,DWORD test,DWORD value,DWORD error){
 DWORD r[32],i,done=0;for(i=0;i<32;i++)r[i]=0;
 r[0]=0x67d1a902;r[1]=stage;r[2]=variant;r[3]=test;r[4]=value;r[5]=error;r[6]=GetTickCount();
 for(i=0;i<20;i++)r[8+i]=progress[variant][i];r[31]=fnv((BYTE*)r,124);
 if(journal==INVALID_HANDLE_VALUE||!WriteFile(journal,r,sizeof(r),&done,0)||done!=sizeof(r)||!FlushFileBuffers(journal))failures++;
}
static void checkpoint(DWORD phase){DWORD i;
 for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}
 v66_phase[7]=failures;v66_phase[1]=phase;
 v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;
 Sleep(90000);v67_ready[3]=0;
}
static int date_case(DWORD test,WCHAR*out,int count){
 SYSTEMTIME s;DWORD i;for(i=0;i<sizeof(s);i++)((BYTE*)&s)[i]=0;
 s.wYear=(test&1)?2026:2000;s.wMonth=(test%12)+1;s.wDay=(test%27)+1;
 if(test>=32){s.wYear=test==32?1900:(test==36?1599:2000);s.wMonth=test==35?13:2;s.wDay=test==32?29:28;return GetDateFormatW(0x409,0,&s,0,out,test==33?1:(test==34?0:count));}
 return GetDateFormatW((test&16)?0x409:0x40d,((test&2)?DATE_LONGDATE:DATE_SHORTDATE)|((test&4)?DATE_USE_ALT_CALENDAR:0),&s,0,out,count);
}
static BOOL patch(DWORD target){DWORD old,again,i;MEMORY_BASIC_INFORMATION q;
 if(tid)return FALSE;
 if(!VirtualQuery(base+0x4d000,&q,sizeof(q))||q.AllocationBase!=base||q.State!=MEM_COMMIT||q.Type!=MEM_IMAGE||q.Protect!=PAGE_EXECUTE_READ)return FALSE;
 if(!VirtualProtect(base+0x4d000,4096,PAGE_EXECUTE_READWRITE,&old))return FALSE;
 for(i=0;i<sizeof(old10);i++)base[0x4d922+i]=target==1?new10[i]:old10[i];
 for(i=0;i<sizeof(old100);i++)base[0x4d8a6+i]=target==2?new100[i]:old100[i];
 if(!VirtualProtect(base+0x4d000,4096,old,&again)||!FlushInstructionCache(GetCurrentProcess(),base+0x4d000,4096))return FALSE;
 return old==PAGE_EXECUTE_READ&&equal(base+0x4d922,target==1?new10:old10,sizeof(old10))&&equal(base+0x4d8a6,target==2?new100:old100,sizeof(old100));
}
static BOOL privilege(void){HANDLE token;TOKEN_PRIVILEGES p;BOOL ok;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
 p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
 p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(token,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(token);return ok;
}
