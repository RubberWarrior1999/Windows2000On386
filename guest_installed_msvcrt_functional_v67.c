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
static DWORD baseline[258][2][9],api_expected[2][16][4],thread_expected[4][4];
static DWORD thread_calls[4],thread_errors[4],thread_sp[4],thread_limit[4],thread_protect[4];
static DWORD fault_tid,fault_mode,fault_count,step_count,fault_old,av_sp,av_edx,av_ebx,av_arg;
extern void __cdecl capture_mapper(void*,DWORD,DWORD,DWORD*);
__asm__(
".text\n.globl _capture_mapper\n_capture_mapper:\n"
"pushfl\npushal\nsubl $48,%esp\n"
"movl 88(%esp),%eax\nmovl %eax,4(%esp)\n"
"movl 92(%esp),%eax\nmovl %eax,(%esp)\n"
"movl 100(%esp),%eax\nmovl %eax,12(%esp)\n"
"movl %esp,%eax\nmovl %eax,20(%esp)\n"
"movl 96(%esp),%eax\nmovl %eax,%ebx\nmovl %eax,%ecx\nmovl %eax,%edx\n"
"movl %eax,%esi\nmovl %eax,%edi\nmovl %eax,%ebp\n"
"pushl $0x202\npopfl\ncall *4(%esp)\npushfl\npushal\n"
/* Normalize captured ESP to its pre-call value, after capturing all flags/GPRs. */
"movl 56(%esp),%eax\nmovl 12(%esp),%edx\naddl $4,%edx\nsubl %eax,%edx\nmovl %edx,12(%esp)\n"
"movl 48(%esp),%edi\nmovl %esp,%esi\nmovl $9,%ecx\ncld\nrep movsl\n"
"addl $84,%esp\npopal\npopfl\nret\n");
static DWORD fnv(const BYTE*p,DWORD n){DWORD h=2166136261u;while(n--)h=(h^*p++)*16777619u;return h;}
static BOOL equal(const BYTE*a,const BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static void note(DWORD stage,DWORD test,DWORD a,DWORD b){DWORD r[32],i,n=0;for(i=0;i<32;i++)r[i]=0;
 r[0]=0x67c7f021;r[1]=stage;r[2]=variant;r[3]=test;r[4]=a;r[5]=b;r[6]=failures;r[7]=GetTickCount();r[31]=fnv((BYTE*)r,124);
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
static BOOL stack_domain(DWORD row){DWORD sp,limit;MEMORY_BASIC_INFORMATION q;
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));
 v66_rows[row][1]=sp;v66_rows[row][2]=limit;
 if(sp<limit||sp-limit<4096||!VirtualQuery((void*)(sp-512),&q,sizeof(q)))return FALSE;
 v66_rows[row][3]=q.State;v66_rows[row][4]=q.Protect;v66_rows[row][5]=q.Type;v66_rows[row][6]=(DWORD)q.AllocationBase;
 return q.State==MEM_COMMIT&&q.Protect==PAGE_READWRITE&&q.Type==MEM_PRIVATE;
}
static void direct_cases(void){DWORD i,h,j,word,out[9],*r=v66_rows[2+variant];r[1]=11;
 if(!stack_domain(20+variant)){r[3]++;failures++;return;}
 for(i=0;i<258;i++)for(h=0;h<2;h++){
  word=(i<256?i*257:(i==256?0x027f:0x0f7f))|(h?0xdead0000u:0);
  capture_mapper(base+0x1f14,word,0x13579bdfu+i*0x10101u+h,out);r[2]++;
  if(out[3]){r[3]++;failures++;}
  if(!variant)for(j=0;j<9;j++)baseline[i][h][j]=out[j];
  else for(j=0;j<9;j++)if((out[j]^baseline[i][h][j])&(j==8?~0x10u:~0u)){r[3]++;failures++;break;}
 }
 r[4]=fnv((BYTE*)baseline,sizeof(baseline));note(11,0,r[2],r[3]);
}
static const DWORD request[16]={0,0,0x100,0x200,0x300,0,0x10000,0x20000,0x8001f,0,0x80000,0,1,0,0x100|0x10000,0x300|0x20000};
static const DWORD mask[16]={0,0x300,0x300,0x300,0x300,0x30000,0x30000,0x30000,0x8001f,0x8001f,0x80000,0x80000,1,1,0x30300,0x30300};
static void public_cases(void){DWORD a,t,result,query,last,*r=v66_rows[6+variant];WORD saved,cw,sw;
 __asm__ volatile("fnstcw %0":"=m"(saved));r[1]=12;
 for(a=0;a<2;a++)for(t=0;t<16;t++){
  __asm__ volatile("fnclex\nfldcw %0"::"m"(saved));SetLastError(0);
  result=api[a](request[t],mask[t]);last=GetLastError();query=api[a](0,0);
  __asm__ volatile("fnstcw %0\nfnstsw %1":"=m"(cw),"=m"(sw));r[2]++;
  if(!variant){api_expected[a][t][0]=result;api_expected[a][t][1]=query;api_expected[a][t][2]=(DWORD)cw|((DWORD)sw<<16);api_expected[a][t][3]=last;}
  else if(api_expected[a][t][0]!=result||api_expected[a][t][1]!=query||api_expected[a][t][2]!=((DWORD)cw|((DWORD)sw<<16))||api_expected[a][t][3]!=last){r[3]++;failures++;}
 }
 __asm__ volatile("fnclex\nfldcw %0"::"m"(saved));r[4]=fnv((BYTE*)api_expected,sizeof(api_expected));note(12,0,r[2],r[3]);
}
static DWORD WINAPI worker(void*arg){DWORD id=(DWORD)arg,i,which,result,query,sp,limit;WORD saved;MEMORY_BASIC_INFORMATION q;
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1;fnstcw %2":"=r"(sp),"=r"(limit),"=m"(saved));thread_sp[id]=sp;thread_limit[id]=limit;
 if(sp<limit||sp-limit<4096||!VirtualQuery((void*)(sp-512),&q,sizeof(q))||q.State!=MEM_COMMIT||q.Protect!=PAGE_READWRITE||q.Type!=MEM_PRIVATE)return 91;
 thread_protect[id]=q.Protect;
 for(i=0;i<1024;i++){
  which=i&3;__asm__ volatile("fnclex\nfldcw %0"::"m"(saved));
  result=api[id&1](which<<8,0x300);query=api[id&1](0,0);
  if(!variant&&i<4)thread_expected[id][which]=result;
  if(result!=thread_expected[id][which]||query!=result)thread_errors[id]++;
  thread_calls[id]++;
 }
 __asm__ volatile("fnclex\nfldcw %0"::"m"(saved));return thread_errors[id];
}
static void concurrent_cases(void){DWORD i,j,id,wait,code,*r=v66_rows[4+variant];HANDLE h[4];r[1]=13;
 for(i=0;i<4;i++){thread_calls[i]=thread_errors[i]=thread_sp[i]=thread_limit[i]=thread_protect[i]=0;h[i]=CreateThread(0,65536,worker,(void*)i,0,&id);if(!h[i]){failures++;note(99,13,i,GetLastError());ExitProcess(91);}live_workers++;}
 wait=WaitForMultipleObjects(4,h,TRUE,300000);r[4]=wait;if(wait-WAIT_OBJECT_0>=4){failures++;note(99,14,wait,GetLastError());ExitProcess(92);}
 for(i=0;i<4;i++){
  code=0xffffffffu;r[5+i]=WaitForSingleObject(h[i],5000);if(r[5+i]!=WAIT_OBJECT_0||!GetExitCodeThread(h[i],&code)||code)failures++;
  r[9+i]=code;r[13+i]=thread_calls[i];r[17+i]=thread_errors[i];r[21+i]=thread_sp[i];r[25+i]=thread_limit[i];
  if(thread_calls[i]!=1024||thread_errors[i]||thread_protect[i]!=PAGE_READWRITE)failures++;
  for(j=0;j<i;j++)if(thread_sp[i]==thread_sp[j])failures++;
  CloseHandle(h[i]);live_workers--;
 }
 r[2]=4096;r[3]=failures;r[29]=fnv((BYTE*)thread_expected,sizeof(thread_expected));note(13,0,wait,failures);
}
static LONG WINAPI handler(EXCEPTION_POINTERS*p){CONTEXT*c=p->ContextRecord;DWORD again;
 if(GetCurrentThreadId()!=fault_tid)return EXCEPTION_CONTINUE_SEARCH;
 if(p->ExceptionRecord->ExceptionCode==EXCEPTION_ACCESS_VIOLATION&&c->Eip==(DWORD)base+0x1f14&&fault_count==0){
  av_sp=c->Esp;av_edx=c->Edx;av_ebx=c->Ebx;av_arg=*(DWORD*)(c->Esp+4);fault_count++;
  if(!VirtualProtect(base+0x1000,4096,fault_old,&again))return EXCEPTION_CONTINUE_SEARCH;
  if(fault_mode)c->EFlags|=0x100;return EXCEPTION_CONTINUE_EXECUTION;
 }
 if(fault_mode&&fault_count==1&&!step_count&&p->ExceptionRecord->ExceptionCode==EXCEPTION_SINGLE_STEP&&c->Eip==(DWORD)base+0x1f14+(variant?4:1)){
  if(variant?(c->Esp!=av_sp||c->Edx!=av_arg):(c->Esp!=av_sp-4||*(DWORD*)c->Esp!=av_ebx))return EXCEPTION_CONTINUE_SEARCH;
  step_count++;c->EFlags&=~0x100u;return EXCEPTION_CONTINUE_EXECUTION;
 }
 return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI fault_worker(void*unused){DWORD expected[9],actual[9],old,j;
 if(!stack_domain(22+variant))return 93;
 capture_mapper(base+0x1f14,0xdead0f7f,0x76543210,expected);
 if(!VirtualProtect(base+0x1000,4096,PAGE_NOACCESS,&fault_old))return 94;
 capture_mapper(base+0x1f14,0xdead0f7f,0x76543210,actual);
 if(!VirtualProtect(base+0x1000,4096,fault_old,&old))return 95;
 for(j=0;j<9;j++)if((expected[j]^actual[j])&(j==8?~0x10u:~0u))return 96;
 return fault_count==1&&step_count==fault_mode?0:97;
}
static void recovery_cases(void){DWORD test,id,wait,code,*r;HANDLE h;
 SetUnhandledExceptionFilter(handler);
 for(test=0;test<2;test++){
  r=v66_rows[10+variant*2+test];r[1]=14;fault_count=step_count=0;fault_mode=test;id=0;
  h=CreateThread(0,65536,fault_worker,0,CREATE_SUSPENDED,&id);if(!h){failures++;ExitProcess(94);}fault_tid=id;live_workers++;
  if(ResumeThread(h)==0xffffffffu){failures++;ExitProcess(95);}
  wait=WaitForSingleObject(h,120000);code=0xffffffffu;if(wait!=WAIT_OBJECT_0){failures++;note(99,15,wait,GetLastError());ExitProcess(96);}
  if(!GetExitCodeThread(h,&code)||code)failures++;CloseHandle(h);live_workers--;fault_tid=0;
  r[2]=test;r[3]=code;r[4]=wait;r[5]=fault_count;r[6]=step_count;r[7]=av_sp;r[8]=av_edx;r[9]=av_ebx;r[10]=av_arg;
  if(fault_count!=1||step_count!=test)failures++;note(14,test,code,fault_count|(step_count<<16));
 }
 SetUnhandledExceptionFilter(0);
}
static BOOL privilege(void){HANDLE token;TOKEN_PRIVILEGES p;BOOL ok;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
 p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
 p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(token,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(token);return ok;
}
void WINAPI start(void){DWORD i,again;FILETIME c,e,k,u;char windows[260],path[300],jp[]="?:\\B67ICF21.BIN";HMODULE module;
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
 __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
 SetProcessWorkingSetSize(GetCurrentProcess(),2<<20,4<<20);
 if(!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows)))failures++;
 GetWindowsDirectoryA(windows,260);for(i=0;windows[i]&&i<260;i++)path[i]=windows[i];
 {const char tail[]="\\SYSTEM32\\MSVCRT.DLL";DWORD j;for(j=0;j<sizeof(tail);j++)path[i+j]=tail[j];}
 module=LoadLibraryA(path);base=(BYTE*)module;v66_rows[0][1]=(DWORD)base;variant=0;
 api[0]=(CONTROL)GetProcAddress(module,"_controlfp");api[1]=(CONTROL)GetProcAddress(module,"_control87");
 if((DWORD)base!=0x78000000||(DWORD)api[0]!=(DWORD)base+0x1ec9||(DWORD)api[1]!=(DWORD)base+0x1edf||!image_bytes(0))failures++;
 if(!failures&&(!VirtualLock(base+0x1000,4096)||!VirtualLock(base+0x12000,4096)))failures++;
 {BYTE*b=(BYTE*)GetModuleHandleA(0);IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(b+((IMAGE_DOS_HEADER*)b)->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);
  for(i=0;i<n->FileHeader.NumberOfSections;i++)if((s[i].Characteristics&IMAGE_SCN_CNT_CODE)||(s[i].Name[0]=='.'&&s[i].Name[1]=='r'))if(!VirtualLock(b+s[i].VirtualAddress,s[i].Misc.VirtualSize))failures++;
 }
 jp[0]=windows[0];journal=CreateFileA(jp,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);if(journal==INVALID_HANDLE_VALUE)failures++;
 v66_rows[0][2]=fnv(base+0x1f14,115);v66_rows[0][3]=fnv(base+0x120b3,66);note(1,0,failures,GetLastError());
 if(!failures){direct_cases();public_cases();concurrent_cases();recovery_cases();}checkpoint(2);
 if(!failures){if(!patch(1))failures++;else{direct_cases();public_cases();concurrent_cases();recovery_cases();}}checkpoint(4);
 if(!live_workers&&base&&image_bytes(variant)){if(!patch(0))failures++;}else failures++;
 if(!image_bytes(0))failures++;v66_rows[0][4]=fnv(base+0x1f14,115);v66_rows[0][5]=fnv(base+0x120b3,66);
 if(!privilege())failures++;note(40,0,failures,0);checkpoint(3);
 if(journal!=INVALID_HANDLE_VALUE)CloseHandle(journal);
 if(ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);for(;;)Sleep(1000);
}
