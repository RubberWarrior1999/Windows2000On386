/* Finite real-x87 public API costs, same addresses/caller; no debugger/TF. */
#include "installed_msvcrt_timing_core_v67.h"
DWORD v67_installed_cost_rows[84][32];
static CONTROL current_api;
static volatile DWORD timing_sink;
static DWORD expected_return,expected_cw,expected_sw;
static void publish(DWORD phase){DWORD i;for(i=0;i<84;i++){v67_installed_cost_rows[i][0]=i;v67_installed_cost_rows[i][31]=fnv((BYTE*)v67_installed_cost_rows[i],124);}checkpoint(phase);}
static void path_for(char*p,char kind,DWORD seq){
 p[0]='C';p[1]=':';p[2]='\\';p[3]='B';p[4]='6';p[5]='7';p[6]=kind;p[7]='2';p[8]='2';p[9]='0'+seq;p[10]='.';p[11]='B';p[12]='I';p[13]='N';p[14]=0;
}
static DWORD choose_sequence(char drive){char path[16];HANDLE f;DWORD seq,got,r[32];
 for(seq=2;seq<=3;seq++){
  path_for(path,'M',seq);path[0]=drive;f=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
  if(f==INVALID_HANDLE_VALUE){if(GetLastError()!=ERROR_FILE_NOT_FOUND)failures++;return seq;}
  got=0;if(!ReadFile(f,r,sizeof(r),&got,0)||got!=sizeof(r)||r[0]!=0x67c02200||r[1]!=seq||r[3]||r[8]!=72||r[31]!=fnv((BYTE*)r,124))failures++;
  CloseHandle(f);
 }
 return 4;
}
static BOOL lock_module(HMODULE module){BYTE*b=(BYTE*)module;DWORD i;BOOL ok=TRUE;IMAGE_NT_HEADERS32*n;IMAGE_SECTION_HEADER*s;
 if(!b)return FALSE;n=(IMAGE_NT_HEADERS32*)(b+((IMAGE_DOS_HEADER*)b)->e_lfanew);s=IMAGE_FIRST_SECTION(n);
 for(i=0;i<n->FileHeader.NumberOfSections;i++)if((s[i].Characteristics&IMAGE_SCN_CNT_CODE)||(s[i].Name[0]=='.'&&s[i].Name[1]=='r'))if(!VirtualLock(b+s[i].VirtualAddress,s[i].Misc.VirtualSize))ok=FALSE;
 return ok;
}
static DWORD time_control_calls(DWORD n,DWORD*r,DWORD leg){LARGE_INTEGER a,b;DWORD i,sum=0,at=10+leg*5;WORD cw,sw;
 a.QuadPart=0;b.QuadPart=0;if(!QueryPerformanceCounter(&a)){failures++;return 0;}
 for(i=0;i<n;i++)sum+=current_api(0,0);
 if(!QueryPerformanceCounter(&b))failures++;
 __asm__ volatile("fnstcw %0\nfnstsw %1":"=m"(cw),"=m"(sw));last_cw[leg]=cw;last_sw[leg]=sw;
 if(cw==expected_cw&&sw==expected_sw&&sum==expected_return*n)r[5]|=1u<<leg;else failures++;
 timing_sink=sum;r[at]=a.LowPart;r[at+1]=a.HighPart;r[at+2]=b.LowPart;r[at+3]=b.HighPart;r[at+4]=sum;
 return b.LowPart-a.LowPart;
}
static void run_control_matrix(void){
 static const DWORD sizes[3]={16384,65536,262144};DWORD api_id,level,aa,repeat,leg,target,index=12,warm,*r,*meta;
 DWORD oldclass=GetPriorityClass(GetCurrentProcess());int oldpriority=GetThreadPriority(GetCurrentThread());LARGE_INTEGER f;WORD cw,sw;
 DWORD*p=v67_installed_cost_rows[3];p[1]=oldclass;p[2]=oldpriority;
 if(!QueryPerformanceFrequency(&f)||!f.QuadPart){failures++;return;}
 v67_installed_cost_rows[0][1]=f.LowPart;v67_installed_cost_rows[0][2]=f.HighPart;
 p[3]=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS);p[4]=SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);
 if(!oldclass||oldpriority==THREAD_PRIORITY_ERROR_RETURN||!p[3]||!p[4]){failures++;goto done;}
 p[5]=GetPriorityClass(GetCurrentProcess());p[6]=GetThreadPriority(GetCurrentThread());if(p[5]!=HIGH_PRIORITY_CLASS||p[6]!=THREAD_PRIORITY_HIGHEST){failures++;goto done;}
 for(api_id=0;api_id<2;api_id++){
  current_api=api[api_id];if(!patch(0)){failures++;goto done;}
  expected_return=current_api(0,0);__asm__ volatile("fnstcw %0\nfnstsw %1":"=m"(cw),"=m"(sw));expected_cw=cw;expected_sw=sw;
  meta=v67_installed_cost_rows[4+api_id];meta[1]=(DWORD)current_api;meta[2]=expected_return;meta[3]=expected_cw;meta[4]=expected_sw;meta[5]=api_id;
  for(level=0;level<3;level++)for(aa=0;aa<2;aa++)for(repeat=0;repeat<6;repeat++){
   r=v67_installed_cost_rows[index++];r[1]=6;r[2]=sizes[level];r[3]=aa;r[4]=repeat&1;r[5]=0;
   for(leg=0;leg<4;leg++){
    target=((leg==1||leg==2)^(repeat&1));if(aa)target=0;
    if(!patch(target)){failures++;goto done;}
    for(warm=0;warm<1024;warm++)timing_sink=current_api(0,0);
    if(!image_bytes(target)){failures++;goto done;}
    r[6+leg]=time_control_calls(sizes[level],r,leg);
    if(image_bytes(target))r[30]|=1u<<(leg+8*target);else failures++;
    if(failures)goto done;
   }
   meta[6]++;v67_installed_cost_rows[0][13]++;note(70,index-1,api_id,failures);
  }
 }
done:
 if(!patch(0))failures++;
 p[7]=(SetThreadPriority(GetCurrentThread(),oldpriority)?1:0)|(SetPriorityClass(GetCurrentProcess(),oldclass)?2:0);
 p[8]=GetPriorityClass(GetCurrentProcess());p[9]=GetThreadPriority(GetCurrentThread());
 if(p[7]!=3||p[8]!=oldclass||p[9]!=(DWORD)oldpriority)failures++;
}
void WINAPI start(void){DWORD i,seq,got,sp,limit;FILETIME c,e,k,u;char windows[260],path[300],jp[16];HANDLE f;DWORD marker[32];HMODULE module;
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 v66_phase[0]=0x66a0d00d;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
 __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));if(!GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u))ExitProcess(90);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
 GetWindowsDirectoryA(windows,260);seq=choose_sequence(windows[0]);if(seq>3)ExitProcess(81);
 path_for(jp,'J',seq);jp[0]=windows[0];journal=CreateFileA(jp,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);if(journal==INVALID_HANDLE_VALUE)failures++;
 for(i=0;windows[i]&&i<260;i++)path[i]=windows[i];{const char tail[]="\\SYSTEM32\\MSVCRT.DLL";DWORD j;for(j=0;j<sizeof(tail);j++)path[i+j]=tail[j];}
 module=LoadLibraryA(path);base=(BYTE*)module;v66_rows[0][1]=(DWORD)base;v66_rows[0][2]=seq;
 api[0]=(CONTROL)GetProcAddress(module,"_controlfp");api[1]=(CONTROL)GetProcAddress(module,"_control87");
 if((DWORD)base!=0x78000000||(DWORD)api[0]!=(DWORD)base+0x1ec9||(DWORD)api[1]!=(DWORD)base+0x1edf||!image_bytes(0))failures++;
 v66_rows[0][3]=SetProcessWorkingSetSize(GetCurrentProcess(),2<<20,4<<20);
 if(!v66_rows[0][3]||!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows))||!VirtualLock(v67_installed_cost_rows,sizeof(v67_installed_cost_rows)))failures++;
 if(!failures&&!patch(0))failures++; /* Force identical COW backing before residency checks. */
 v66_rows[0][4]=lock_module(GetModuleHandleA(0));v66_rows[0][5]=lock_module(module);v66_rows[0][6]=lock_module(GetModuleHandleA("kernel32.dll"));v66_rows[0][7]=lock_module(GetModuleHandleA("ntdll.dll"));
 if(!v66_rows[0][4]||!v66_rows[0][5]||!v66_rows[0][6]||!v66_rows[0][7])failures++;
 __asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));v66_rows[0][24]=sp-limit;if(sp<limit||sp-limit<4096)failures++;
 v67_installed_cost_rows[0][30]=failures;note(1,seq,failures,0);publish(6);
 if(!failures)run_control_matrix();
 if(!patch(0))failures++;note(80,seq,v67_installed_cost_rows[0][13],failures);publish(1);
 if(!privilege())failures++;
 if(!failures){
  for(i=0;i<32;i++)marker[i]=0;marker[0]=0x67c02200;marker[1]=seq;marker[2]=v66_phase[2];marker[3]=failures;marker[4]=v66_phase[5];marker[5]=v66_phase[6];marker[6]=v67_installed_cost_rows[0][1];marker[7]=v67_installed_cost_rows[0][2];marker[8]=v67_installed_cost_rows[0][13];marker[31]=fnv((BYTE*)marker,124);
  path_for(jp,'M',seq);jp[0]=windows[0];f=CreateFileA(jp,GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
  if(f==INVALID_HANDLE_VALUE)failures++;else{got=0;if(!WriteFile(f,marker,sizeof(marker),&got,0)||got!=sizeof(marker)||!FlushFileBuffers(f))failures++;CloseHandle(f);}
 }
 note(40,seq,failures,0);publish(failures?3:seq);if(journal!=INVALID_HANDLE_VALUE)CloseHandle(journal);
 if(ExitWindowsEx(failures?EWX_SHUTDOWN:(seq==2?EWX_REBOOT:EWX_SHUTDOWN),0))ExitProcess(0);for(;;)Sleep(1000);
}
