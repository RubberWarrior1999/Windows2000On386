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
static LONG WINAPI handler(EXCEPTION_POINTERS*p){DWORD slot,at,divisor;volatile DWORD*r=progress[variant];CONTEXT*c=p->ContextRecord;
 if(GetCurrentThreadId()!=tid)return EXCEPTION_CONTINUE_SEARCH;
 if(p->ExceptionRecord->ExceptionCode!=EXCEPTION_SINGLE_STEP){note(99,c->Eip,p->ExceptionRecord->ExceptionCode,0);return EXCEPTION_CONTINUE_SEARCH;}
 if(step_slot){
  slot=step_slot-1;at=slot?12:4;
  if(c->Eip!=(DWORD)base+(slot?0x4d8a6:0x4d922)+2)return EXCEPTION_CONTINUE_SEARCH;
  r[26+slot]++;v66_rows[42+variant][1+slot*8]=c->Eax;v66_rows[42+variant][2+slot*8]=c->Edx;
  v66_rows[42+variant][3+slot*8]=c->Ebx;v66_rows[42+variant][4+slot*8]=c->Ecx;v66_rows[42+variant][5+slot*8]=c->EFlags;
  if(!slot){if(variant==1){if(c->Edx!=r[at+1]-r[at+2])r[3]++;}else if(c->Edx!=r[at])r[3]++;}
  else if(c->Ecx!=(variant==2?r[at+1]:r[at]))r[3]++;
  step_slot=0;c->Dr6=0;c->EFlags&=~0x100u;return EXCEPTION_CONTINUE_EXECUTION;
 }
 if(c->Eip==(DWORD)base+0x4d922){slot=0;at=4;divisor=10;}
 else if(c->Eip==(DWORD)base+0x4d8a6){slot=1;at=12;divisor=100;}
 else return EXCEPTION_CONTINUE_SEARCH;
 r[slot]++;r[24+slot]=r[18];r[at]=c->Eax;r[at+1]=c->Edx;r[at+2]=c->Ebx;r[at+3]=c->EFlags;
 if((ULONGLONG)c->Eax*divisor+c->Edx!=c->Ebx||c->Edx>=divisor)r[3]++;
 c->Dr7&=~(1u<<(2*slot));c->Dr6=0;c->EFlags|=0x10100;step_slot=slot+1;
 return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI worker(void*unused){WCHAR out[256];DWORD t,j,test,error,sp,limit;int n;volatile DWORD*r=progress[variant];
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));r[20]=sp-limit;
 if(sp<limit||sp-limit<4096){note(90,0,sp-limit,93);return 93;}
 for(t=0;t<38;t++){
  test=t?t-1:7;for(j=0;j<256;j++)out[j]=0xa5a5;r[18]=test;note(20,test,t,0);
  SetLastError(0);n=date_case(test,out,256);error=GetLastError();
  if(!variant){returns[t]=n;errors[t]=error;for(j=0;j<256;j++)expected[t][j]=out[j];}
  else if(n!=(int)returns[t]||(!n&&error!=errors[t])||!equal((BYTE*)out,(BYTE*)expected[t],512))r[3]++;
  v66_rows[4+t][1+variant*5]=n;v66_rows[4+t][2+variant*5]=error;v66_rows[4+t][3+variant*5]=fnv((BYTE*)out,512);
  v66_rows[4+t][4+variant*5]=test;v66_rows[4+t][5+variant*5]=r[3];r[16]=t+1;note(21,test,n,error);
 }
 return r[3];
}
static BOOL privilege(void){HANDLE token;TOKEN_PRIVILEGES p;BOOL ok;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
 p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
 p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(token,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(token);return ok;
}
void WINAPI start(void){DWORD i,id,wait,code;HANDLE thread;CONTEXT c;FILETIME created,e,k,u;char windows[260],path[]="?:\\B67MFUNC.BIN";
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
 __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&created,&e,&k,&u);v66_phase[5]=created.dwLowDateTime;v66_phase[6]=created.dwHighDateTime;
 SetProcessWorkingSetSize(GetCurrentProcess(),2<<20,4<<20);
 if(!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows)))failures++;
 base=(BYTE*)GetModuleHandleA("kernel32.dll");v66_rows[0][1]=(DWORD)base;
 if((DWORD)base!=0x7c570000||!equal(base+0x4d922,old10,sizeof(old10))||!equal(base+0x4d8a6,old100,sizeof(old100)))failures++;
 if(!failures&&!VirtualLock(base+0x4c000,8192))failures++;
 {BYTE*b=(BYTE*)GetModuleHandleA(0);IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(b+((IMAGE_DOS_HEADER*)b)->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);
  for(i=0;i<n->FileHeader.NumberOfSections;i++)if((s[i].Characteristics&IMAGE_SCN_CNT_CODE)||(s[i].Name[0]=='.'&&s[i].Name[1]=='r'))if(!VirtualLock(b+s[i].VirtualAddress,s[i].Misc.VirtualSize))failures++;
 }
 GetWindowsDirectoryA(windows,260);path[0]=windows[0];journal=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
 if(journal==INVALID_HANDLE_VALUE)failures++;note(1,0,failures,GetLastError());checkpoint(2);
 SetUnhandledExceptionFilter(handler);
 for(variant=0;variant<3&&!failures;variant++){
  if(!patch(variant)){failures++;note(90,1,0,GetLastError());break;}
  note(10,0,variant,0);step_slot=0;id=0;thread=CreateThread(0,65536,worker,0,CREATE_SUSPENDED,&id);tid=id;
  if(!thread){tid=0;failures++;note(90,2,0,GetLastError());break;}
  for(i=0;i<sizeof(c);i++)((BYTE*)&c)[i]=0;c.ContextFlags=CONTEXT_DEBUG_REGISTERS;c.Dr0=(DWORD)base+0x4d922;c.Dr1=(DWORD)base+0x4d8a6;c.Dr7=5;
  if(!SetThreadContext(thread,&c)||ResumeThread(thread)==0xffffffffu){failures++;note(90,3,0,GetLastError());ExitProcess(97);}
  wait=WaitForSingleObject(thread,120000);code=0xffffffffu;v66_rows[1+variant][29]=wait;
  if(wait!=WAIT_OBJECT_0){failures++;note(90,4,wait,GetLastError());ExitProcess(98);}
  if(!GetExitCodeThread(thread,&code)||code)failures++;v66_rows[1+variant][30]=code;CloseHandle(thread);tid=0;
  for(i=0;i<28;i++)v66_rows[1+variant][1+i]=progress[variant][i];
  if(progress[variant][0]!=1||progress[variant][1]!=1||progress[variant][3]||progress[variant][16]!=38||progress[variant][26]!=1||progress[variant][27]!=1||step_slot)failures++;
  note(30,0,wait,code);
  if(variant>0)checkpoint(variant==1?4:5);
 }
 variant=0;if(!patch(0))failures++;SetUnhandledExceptionFilter(0);
 if(!privilege())failures++;note(40,0,failures,0);checkpoint(3);
 if(journal!=INVALID_HANDLE_VALUE)CloseHandle(journal);
 if(ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);for(;;)Sleep(1000);
}
