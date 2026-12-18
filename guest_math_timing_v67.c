/* One finite two-boot public API timing matrix; no debugger in timed calls. */
#include "math_timing_core_v67.h"
DWORD v67_math_rows[84][32];
#include "math_timing_matrix_v67.h"

static void publish(DWORD phase){DWORD i;
 for(i=0;i<84;i++){v67_math_rows[i][0]=i;v67_math_rows[i][31]=fnv((BYTE*)v67_math_rows[i],124);}
 checkpoint(phase);
}
static void path_for(char*p,char kind,DWORD seq){
 p[0]='C';p[1]=':';p[2]='\\';p[3]='B';p[4]='6';p[5]='7';p[6]=kind;p[7]='1';p[8]='9';p[9]='0'+seq;p[10]='.';p[11]='B';p[12]='I';p[13]='N';p[14]=0;
}
static DWORD choose_sequence(char drive){char path[16];HANDLE f;DWORD seq,got,r[32];
 for(seq=2;seq<=3;seq++){
  path_for(path,'M',seq);path[0]=drive;f=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
  if(f==INVALID_HANDLE_VALUE){if(GetLastError()!=ERROR_FILE_NOT_FOUND)failures++;return seq;}
  got=0;if(!ReadFile(f,r,sizeof(r),&got,0)||got!=sizeof(r)||r[0]!=0x67a11900||r[1]!=seq||r[3]||r[31]!=fnv((BYTE*)r,124))failures++;
  CloseHandle(f);
 }
 return 4;
}
static BOOL lock_module(HMODULE module){BYTE*b=(BYTE*)module;DWORD i;BOOL ok=TRUE;IMAGE_NT_HEADERS32*n;IMAGE_SECTION_HEADER*s;
 if(!b)return FALSE;n=(IMAGE_NT_HEADERS32*)(b+((IMAGE_DOS_HEADER*)b)->e_lfanew);s=IMAGE_FIRST_SECTION(n);
 for(i=0;i<n->FileHeader.NumberOfSections;i++)if((s[i].Characteristics&IMAGE_SCN_CNT_CODE)||(s[i].Name[0]=='.'&&s[i].Name[1]=='r'))if(!VirtualLock(b+s[i].VirtualAddress,s[i].Misc.VirtualSize))ok=FALSE;
 return ok;
}
void WINAPI start(void){DWORD i,seq,got,sp,limit;FILETIME c,e,k,u;char windows[260],path[16];HANDLE f;DWORD marker[32];int returned;
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
 __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));
 if(!GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u))ExitProcess(90);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
 GetWindowsDirectoryA(windows,260);seq=choose_sequence(windows[0]);if(seq>3)ExitProcess(81);
 path_for(path,'J',seq);path[0]=windows[0];journal=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
 if(journal==INVALID_HANDLE_VALUE)failures++;
 base=(BYTE*)GetModuleHandleA("kernel32.dll");v66_rows[0][1]=(DWORD)base;v66_rows[0][2]=seq;
 if((DWORD)base!=0x7c570000||!equal(base+0x4d922,old10,sizeof(old10))||!equal(base+0x4d8a6,old100,sizeof(old100)))failures++;
 v66_rows[0][3]=SetProcessWorkingSetSize(GetCurrentProcess(),2<<20,4<<20);
 if(!v66_rows[0][3]||!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows))||!VirtualLock(v67_math_rows,sizeof(v67_math_rows)))failures++;
 v66_rows[0][4]=lock_module(GetModuleHandleA(0));v66_rows[0][5]=lock_module((HMODULE)base);v66_rows[0][6]=lock_module(GetModuleHandleA("ntdll.dll"));
 if(!v66_rows[0][4]||!v66_rows[0][5]||!v66_rows[0][6])failures++;
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));v66_rows[0][24]=sp-limit;if(sp<limit||sp-limit<4096)failures++;
 for(i=0;i<256;i++)expected[0][i]=0xa5a5;
 if(!failures){SetLastError(0);returned=date_case(7,expected[0],256);returns[0]=returned;errors[0]=GetLastError();if(returned<=0||!patch(0))failures++;}
 v67_math_rows[0][30]=failures;note(1,seq,failures,0);publish(6);
 if(!failures)run_date_matrix();
 if(!patch(0))failures++;note(80,seq,v67_math_rows[4][13],failures);publish(1);
 if(!privilege())failures++;
 if(!failures){
  for(i=0;i<32;i++)marker[i]=0;marker[0]=0x67a11900;marker[1]=seq;marker[2]=v66_phase[2];marker[3]=failures;marker[4]=v66_phase[5];marker[5]=v66_phase[6];marker[6]=v67_math_rows[4][1];marker[7]=v67_math_rows[4][2];marker[8]=v67_math_rows[4][13];marker[31]=fnv((BYTE*)marker,124);
  path_for(path,'M',seq);path[0]=windows[0];f=CreateFileA(path,GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
  if(f==INVALID_HANDLE_VALUE)failures++;else{got=0;if(!WriteFile(f,marker,sizeof(marker),&got,0)||got!=sizeof(marker)||!FlushFileBuffers(f))failures++;CloseHandle(f);}
 }
 note(40,seq,failures,0);publish(failures?3:seq);if(journal!=INVALID_HANDLE_VALUE)CloseHandle(journal);
 if(ExitWindowsEx(failures?EWX_SHUTDOWN:(seq==2?EWX_REBOOT:EWX_SHUTDOWN),0))ExitProcess(0);for(;;)Sleep(1000);
}
