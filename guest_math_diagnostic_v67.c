/* Original GetDateFormatW only. Durable bounded diagnostics, no candidate patch. */
#include <windows.h>
volatile DWORD v66_phase[16],v67_ready[4];
DWORD v66_rows[48][32];
static volatile DWORD progress[32],owned_tid;
static BYTE *kernel_base;
static HANDLE journal=INVALID_HANDLE_VALUE;
static DWORD failures;
static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static void note(DWORD stage,DWORD test,DWORD value,DWORD error){
 DWORD r[32],i,done;for(i=0;i<32;i++)r[i]=0;
 r[0]=0x67d1a901;r[1]=stage;r[2]=test;r[3]=value;r[4]=error;r[5]=GetCurrentThreadId();r[6]=GetTickCount();
 for(i=0;i<20;i++)r[8+i]=progress[i];r[31]=fnv((BYTE*)r,124);
 if(journal!=INVALID_HANDLE_VALUE){WriteFile(journal,r,sizeof(r),&done,0);FlushFileBuffers(journal);}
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
static LONG WINAPI diagnostic_handler(EXCEPTION_POINTERS*p){DWORD slot,offset;
 if(GetCurrentThreadId()!=owned_tid)return EXCEPTION_CONTINUE_SEARCH;
 if(p->ExceptionRecord->ExceptionCode!=EXCEPTION_SINGLE_STEP){note(99,p->ContextRecord->Eip,p->ExceptionRecord->ExceptionCode,0);return EXCEPTION_CONTINUE_SEARCH;}
 if(p->ContextRecord->Eip==(DWORD)kernel_base+0x4d922){slot=0;offset=4;}
 else if(p->ContextRecord->Eip==(DWORD)kernel_base+0x4d8a6){slot=1;offset=12;}
 else{note(99,p->ContextRecord->Eip,p->ExceptionRecord->ExceptionCode,p->ContextRecord->Dr6);return EXCEPTION_CONTINUE_SEARCH;}
 progress[slot]++;progress[24+slot]=progress[18];progress[offset]=p->ContextRecord->Eax;progress[offset+1]=p->ContextRecord->Edx;progress[offset+2]=p->ContextRecord->Ebx;progress[offset+3]=p->ContextRecord->EFlags;
 /* One witness per site. Disable its DR slot before continuation, so this
    diagnostic does not depend on repeated-breakpoint RF suppression. */
 p->ContextRecord->Dr7&=~(1u<<(2*slot));p->ContextRecord->Dr6=0;p->ContextRecord->EFlags|=0x10000;
 return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI worker(void*unused){WCHAR out[256];DWORD t,j,error,sp,limit;int n;
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));progress[20]=sp-limit;
 if(sp<limit||sp-limit<4096){note(90,0,sp-limit,93);return 93;}
 progress[18]=7;note(10,7,0,0);SetLastError(0);n=date_case(7,out,256);error=GetLastError();note(11,7,n,error);
 for(t=0;t<37;t++){
  for(j=0;j<256;j++)out[j]=0xa5a5;
  progress[18]=t;note(20,t,0,0);SetLastError(0);n=date_case(t,out,256);error=GetLastError();
  progress[16]=t+1;progress[17]=fnv((BYTE*)out,sizeof(out));note(21,t,n,error);
 }
 return 0;
}
static BOOL privilege(void){HANDLE token;TOKEN_PRIVILEGES p;BOOL ok;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
 p.PrivilegeCount=1;if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
 p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);ok=AdjustTokenPrivileges(token,FALSE,&p,0,0,0)&&GetLastError()==0;CloseHandle(token);return ok;
}
void WINAPI start(void){DWORD i,id=0,wait=0xffffffffu,code=0xffffffffu,sp,limit;FILETIME c,e,k,u;HANDLE thread=0;CONTEXT context;char windows[260],path[]="?:\\B67MDIAG.BIN";
 static const BYTE old10[]={0x8b,0xd0,0x6b,0xd2,0xf6,0x03,0xda,0x48,0x83,0xf8,0x08};
 static const BYTE old100[]={0x8b,0xc8,0x6b,0xc9,0x9c,0x03,0xd9,0x83,0xf8,0x03};
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
 __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
 SetProcessWorkingSetSize(GetCurrentProcess(),2<<20,4<<20);
 if(!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows)))failures++;
 kernel_base=(BYTE*)GetModuleHandleA("kernel32.dll");v66_rows[0][2]=(DWORD)kernel_base;
 if((DWORD)kernel_base!=0x7c570000)failures++;
 else{
  for(i=0;i<sizeof(old10);i++)if(kernel_base[0x4d922+i]!=old10[i])failures++;
  for(i=0;i<sizeof(old100);i++)if(kernel_base[0x4d8a6+i]!=old100[i])failures++;
  if(!VirtualLock(kernel_base+0x4d000,4096))failures++;
 }
 {BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);
  for(i=0;i<n->FileHeader.NumberOfSections;i++)if((s[i].Characteristics&IMAGE_SCN_CNT_CODE)||(s[i].Name[0]=='.'&&s[i].Name[1]=='r'))if(!VirtualLock(base+s[i].VirtualAddress,s[i].Misc.VirtualSize))failures++;
 }
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));v66_rows[0][24]=sp-limit;if(sp<limit||sp-limit<4096)failures++;
 GetWindowsDirectoryA(windows,260);path[0]=windows[0];journal=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
 if(journal==INVALID_HANDLE_VALUE)failures++;note(1,0,failures,GetLastError());checkpoint(2);
 if(!failures){
  SetUnhandledExceptionFilter(diagnostic_handler);thread=CreateThread(0,65536,worker,0,CREATE_SUSPENDED,&id);owned_tid=id;v66_rows[0][16]=id;
  if(!thread){failures++;note(90,0,0,GetLastError());}
  else{
   for(i=0;i<sizeof(context);i++)((BYTE*)&context)[i]=0;
   context.ContextFlags=CONTEXT_DEBUG_REGISTERS;context.Dr0=(DWORD)kernel_base+0x4d922;context.Dr1=(DWORD)kernel_base+0x4d8a6;context.Dr7=5;
   if(!SetThreadContext(thread,&context)||ResumeThread(thread)==0xffffffffu){failures++;note(90,1,0,GetLastError());}
   else{v66_rows[0][14]=GetTickCount();SetLastError(0);wait=WaitForSingleObject(thread,120000);v66_rows[0][11]=GetLastError();v66_rows[0][15]=GetTickCount();v66_rows[0][13]=GetExitCodeThread(thread,&code);v66_rows[0][10]=wait;v66_rows[0][12]=code;note(30,0,wait,code);if(wait!=WAIT_OBJECT_0||!v66_rows[0][13]||code)failures++;}
   if(wait==WAIT_OBJECT_0){owned_tid=0;SetUnhandledExceptionFilter(0);}CloseHandle(thread);
  }
 }
 for(i=0;i<30;i++)v66_rows[1][i+1]=progress[i];
 v66_rows[0][19]=progress[16];if(progress[16]!=37)failures++;
 if(!privilege())failures++;note(40,0,failures,0);checkpoint(3);
 if(ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);note(91,0,0,GetLastError());for(;;)Sleep(1000);
}
