/* One private Server2003 NTDLL alias; source system NTDLL is never patched. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "native_time_vectors_v66.h"
typedef struct {SHORT f[8];} FIELDS;
typedef void (WINAPI *TIMEFN)(const LARGE_INTEGER*,FIELDS*);
typedef struct {DWORD r[9];} CAPTURE;
typedef struct FRAME {struct FRAME *previous;void *handler;} FRAME;
static HANDLE logh,fileh;
static HMODULE module;
static TIMEFN function;
static BYTE *data,*codepage;
static LARGE_INTEGER input;
static FIELDS *output;
static CAPTURE baseline[VECTOR_COUNT],capture;
static FIELDS expected[VECTOR_COUNT];
static BYTE diskbuf[4096];
static DWORD failures,logused,events,step_count,step_hits,debug_mode,step_entered;
static char logbuf[4096],logpath[MAX_PATH],dllpath[MAX_PATH],cowpath[MAX_PATH];
static BYTE *repair;
static DWORD repair_size,repair_protect;
static DWORD fault_context[8][13],step_rvas[4096],step_dr6[4096],step_dr7[4096],step_flags[4096];
static DWORD base_event[8][13],base_count;
static int pinned;
static void flush(void){DWORD n;if(logused){WriteFile(logh,logbuf,logused,&n,0);logused=0;}FlushFileBuffers(logh);}
static void text(const char*s){while(*s){logbuf[logused++]=*s++;if(logused==sizeof(logbuf))flush();}}
static void hex(DWORD n){char b[11];unsigned i;b[0]='0';b[1]='x';for(i=0;i<8;i++)b[i+2]="0123456789abcdef"[(n>>(28-4*i))&15];b[10]=0;text(b);}
static void line(const char*s,DWORD n){text(s);text(" ");hex(n);text("\r\n");flush();}
static int equal(const void*a,const void*b,DWORD n){DWORD i;for(i=0;i<n;i++)if(((const BYTE*)a)[i]!=((const BYTE*)b)[i])return 0;return 1;}
static void rootpath(char*p,const char*s){char w[MAX_PATH];GetWindowsDirectoryA(w,MAX_PATH);p[0]=w[0];p[1]=':';p[2]='\\';p[3]=0;lstrcatA(p,s);}
static void failure(const char*s){line(s,GetLastError());failures++;}
static void setinput(DWORD n){input.LowPart=vectors[n].lo;input.HighPart=(LONG)vectors[n].hi;}
static void install_frame(FRAME*f){__asm__ volatile("movl %%fs:0,%0":"=r"(f->previous));f->handler=0;}
static int __cdecl handler(EXCEPTION_RECORD*r,void*frame,CONTEXT*c,void*dispatcher){DWORD old,n=events;ULONG_PTR at;(void)frame;(void)dispatcher;
 if(r->ExceptionCode==EXCEPTION_SINGLE_STEP&&debug_mode){DWORD p=c->Eip-(DWORD)module;if(step_count<4096){step_rvas[step_count]=p;step_dr6[step_count]=c->Dr6;step_dr7[step_count]=c->Dr7;step_flags[step_count]=c->EFlags;step_count++;}else{failures++;c->EFlags&=~0x100;debug_mode=0;return 0;}
  if(debug_mode==2){if((c->Dr6&1)&&p==WINDOW_RVA)step_hits++;else failures++;c->Dr7&=~1;c->EFlags|=0x10000;}
  else{if(c->Eip>=(DWORD)module&&c->Eip<(DWORD)module+SOURCE_IMAGE_SIZE){step_entered=1;c->EFlags|=0x100;}else if(step_entered)c->EFlags&=~0x100;else c->EFlags|=0x100;}
  return 0;}
 if((r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION&&r->ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION)||r->NumberParameters<2)return 1;
 at=r->ExceptionInformation[1];if(at<(ULONG_PTR)repair||at>=(ULONG_PTR)(repair+repair_size)||n>=8)return 1;
 fault_context[n][0]=r->ExceptionCode;fault_context[n][1]=(DWORD)r->ExceptionInformation[0];fault_context[n][2]=(DWORD)at;fault_context[n][3]=c->Eip-(DWORD)module;
 fault_context[n][4]=c->Eax;fault_context[n][5]=c->Ecx;fault_context[n][6]=c->Edx;fault_context[n][7]=c->Ebx;fault_context[n][8]=c->Esp;fault_context[n][9]=c->Ebp;fault_context[n][10]=c->Esi;fault_context[n][11]=c->Edi;fault_context[n][12]=c->EFlags;events=n+1;
 if(r->ExceptionCode==EXCEPTION_ACCESS_VIOLATION&&!VirtualProtect(repair,repair_size,repair_protect,&old))return 1;
 return 0;
}
__attribute__((naked,noinline,used)) void WINAPI calltime(TIMEFN fn,const LARGE_INTEGER*in,FIELDS*out,CAPTURE*cap){
 __asm__ volatile("pushal;pushfl;pushl 48(%esp);pushl 48(%esp);"
 "movl $0x12345678,%eax;movl $0x891abcde,%ecx;movl $0x76543210,%edx;movl $0xdeadbeef,%ebx;movl $0x23456789,%ebp;movl $0x87654321,%esi;movl $0x3456789a,%edi;pushl $0x202;popfl;"
 "call *48(%esp);pushfl;pushal;movl 88(%esp),%edi;movl %esp,%esi;movl $9,%ecx;cld;rep movsl;popal;popfl;popfl;popal;ret $16");
}
__attribute__((naked,noinline,used)) void WINAPI steptime(TIMEFN fn,const LARGE_INTEGER*in,FIELDS*out,CAPTURE*cap){
 __asm__ volatile("pushal;pushfl;pushl 48(%esp);pushl 48(%esp);"
 "movl $0x12345678,%eax;movl $0x891abcde,%ecx;movl $0x76543210,%edx;movl $0xdeadbeef,%ebx;movl $0x23456789,%ebp;movl $0x87654321,%esi;movl $0x3456789a,%edi;pushl $0x302;popfl;"
 "call *48(%esp);pushfl;pushal;movl 88(%esp),%edi;movl %esp,%esi;movl $9,%ecx;cld;rep movsl;popal;popfl;popfl;popal;ret $16");
}
static int pin(void){MEMORY_BASIC_INFORMATION q;if(!VirtualQuery(codepage,&q,sizeof(q))||q.State!=MEM_COMMIT||q.Type!=MEM_IMAGE||q.AllocationBase!=(void*)module||q.Protect!=PAGE_EXECUTE_READ)return 0;if(!VirtualLock(codepage,4096))return 0;pinned=1;return 1;}
static int patch(DWORD variant){DWORD old,i;if(pinned){if(!VirtualUnlock(codepage,4096))return 0;pinned=0;}if(!VirtualProtect((BYTE*)module+WINDOW_RVA,WINDOW_BYTES,PAGE_EXECUTE_READWRITE,&old))return 0;
 for(i=0;i<WINDOW_BYTES;i++)((BYTE*)module)[WINDOW_RVA+i]=variant?new_bytes[i]:old_bytes[i];
 if(!FlushInstructionCache(GetCurrentProcess(),(BYTE*)module+WINDOW_RVA,WINDOW_BYTES))return 0;if(!VirtualProtect((BYTE*)module+WINDOW_RVA,WINDOW_BYTES,old,&i))return 0;return pin();}
static int bind_text(DWORD variant){DWORD at,n,i;for(at=0;at<TEXT_BYTES;at+=n){n=TEXT_BYTES-at;if(n>sizeof(diskbuf))n=sizeof(diskbuf);if(SetFilePointer(fileh,TEXT_FILE_OFFSET+at,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER&&GetLastError())return 0;{DWORD got;if(!ReadFile(fileh,diskbuf,n,&got,0)||got!=n)return 0;}
  for(i=0;i<n;i++){DWORD rva=TEXT_RVA+at+i;BYTE wanted=diskbuf[i];if(variant&&rva>=WINDOW_RVA&&rva<WINDOW_RVA+WINDOW_BYTES)wanted=new_bytes[rva-WINDOW_RVA];if(((BYTE*)module)[rva]!=wanted)return 0;}}
 return 1;}
static void normal_tests(void){DWORD variant,n;for(variant=0;variant<2;variant++){if(!patch(variant)||!bind_text(variant)){failure("PATCH_OR_BIND_FAILED");return;}
 for(n=0;n<VECTOR_COUNT;n++){setinput(n);calltime(function,&input,output,&capture);if(!variant){baseline[n]=capture;expected[n]=*output;}else if(!equal(&baseline[n],&capture,sizeof(capture))||!equal(&expected[n],output,sizeof(*output)))failure("NORMAL_DIFFERENTIAL_FAILED");if(vectors[n].oracle&&!equal(vectors[n].fields,output,sizeof(*output)))failure("GREGORIAN_ORACLE_FAILED");}}
 line("NORMAL_CASES_PER_VARIANT",VECTOR_COUNT);line("NORMAL_FAILURES_TOTAL",failures);}
static void fault_tests(void){DWORD mode,variant,i,j,old;FRAME frame;CAPTURE state[2];FIELDS values[2];LARGE_INTEGER*arg;FIELDS*dest;
 for(mode=0;mode<6;mode++)for(variant=0;variant<2;variant++){
  if(!patch(variant)){failure("FAULT_PATCH_FAILED");return;}VirtualProtect(data,8192,PAGE_READWRITE,&old);for(i=0;i<8192;i++)data[i]=0x5a;setinput(ORACLE_INDEX);arg=&input;dest=output;events=0;repair_protect=PAGE_READWRITE;repair_size=4096;
  if(mode==0){*(LARGE_INTEGER*)(data+16)=input;arg=(LARGE_INTEGER*)(data+16);repair=data;VirtualProtect(data,4096,PAGE_NOACCESS,&old);}
  if(mode==1){dest=(FIELDS*)(data+16);repair=data;VirtualProtect(data,4096,PAGE_READONLY,&old);}
  if(mode==2){dest=(FIELDS*)(data+16);repair=data;VirtualProtect(data,4096,PAGE_READWRITE|PAGE_GUARD,&old);}
  if(mode==3){dest=(FIELDS*)(data+4096-8);repair=data+4096;VirtualProtect(data+4096,4096,PAGE_NOACCESS,&old);}
  if(mode==4){arg=(LARGE_INTEGER*)(data+4096-4);*arg=input;repair=data+4096;VirtualProtect(data+4096,4096,PAGE_NOACCESS,&old);}
  if(mode==5){if(pinned){VirtualUnlock(codepage,4096);pinned=0;}repair=codepage;repair_protect=PAGE_EXECUTE_READ;VirtualProtect(codepage,4096,PAGE_NOACCESS,&old);}
  install_frame(&frame);frame.handler=(void*)handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");calltime(function,arg,dest,&state[variant]);__asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");values[variant]=*dest;
  text("FAULT mode ");hex(mode);text(" variant ");hex(variant);text(" events ");hex(events);text("\r\n");for(i=0;i<events;i++){text("CONTEXT");for(j=0;j<13;j++){text(" ");hex(fault_context[i][j]);}text("\r\n");}flush();
  if(events!=1)failure("FAULT_EVENT_COUNT_FAILED");if(!variant){base_count=events;for(i=0;i<events;i++)for(j=0;j<13;j++)base_event[i][j]=fault_context[i][j];}else{if(events!=base_count||!equal(base_event,fault_context,events*sizeof(fault_context[0]))||!equal(&state[0],&state[1],sizeof(CAPTURE))||!equal(&values[0],&values[1],sizeof(FIELDS)))failure("FAULT_CONTEXT_DIFFERENTIAL_FAILED");}
  VirtualProtect(data,8192,PAGE_READWRITE,&old);if(mode==5&&!pin())failure("CODE_REPIN_FAILED");
 }line("FAULT_CASES",12);}
static void cow_tests(void){HANDLE f,map;BYTE *shared,*copy;DWORD variant,i,w;FIELDS fields[2];CAPTURE caps[2];LPVOID preferred=0;
 f=CreateFileA(cowpath,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(f==INVALID_HANDLE_VALUE){failure("COW_FILE_FAILED");return;}for(i=0;i<4096;i++)diskbuf[i]=0x5a;if(!WriteFile(f,diskbuf,4096,&w,0)||w!=4096){failure("COW_WRITE_FAILED");CloseHandle(f);return;}
 map=CreateFileMappingA(f,0,PAGE_READWRITE,0,4096,0);shared=map?(BYTE*)MapViewOfFile(map,FILE_MAP_READ,0,0,4096):0;if(!shared){failure("COW_MAPPING_FAILED");if(map)CloseHandle(map);CloseHandle(f);return;}
 for(variant=0;variant<2;variant++){copy=(BYTE*)MapViewOfFileEx(map,FILE_MAP_COPY,0,0,4096,preferred);if(!copy){failure("COW_VIEW_FAILED");break;}preferred=copy;if(!patch(variant)){failure("COW_PATCH_FAILED");UnmapViewOfFile(copy);break;}setinput(ORACLE_INDEX);calltime(function,&input,(FIELDS*)(copy+16),&caps[variant]);fields[variant]=*(FIELDS*)(copy+16);for(i=0;i<4096;i++)if(shared[i]!=0x5a){failure("COW_SHARED_DATA_CHANGED");break;}UnmapViewOfFile(copy);}
 if(variant==2&&(!equal(&caps[0],&caps[1],sizeof(CAPTURE))||!equal(&fields[0],&fields[1],sizeof(FIELDS))))failure("COW_DIFFERENTIAL_FAILED");UnmapViewOfFile(shared);CloseHandle(map);CloseHandle(f);line("COW_VARIANTS_COMPLETED",variant);}

static volatile DWORD probe_entered;
static DWORD notify_suppressed,serial_only;
static int contains(const char*a,const char*b){DWORD i,j;for(i=0;a[i];i++){for(j=0;b[j]&&a[i+j]==b[j];j++);if(!b[j])return 1;}return 0;}
static DWORD WINAPI probe_thread(void*p){(void)p;probe_entered=1;return 0x66;}
static void thread_context(HANDLE h){CONTEXT c;DWORD n=SuspendThread(h);line("SUSPEND_PREVIOUS",n);if(n==(DWORD)-1)return;c.ContextFlags=CONTEXT_FULL;if(GetThreadContext(h,&c)){text("THREAD_CONTEXT EIP ");hex(c.Eip);text(" ESP ");hex(c.Esp);text(" EBP ");hex(c.Ebp);text(" EAX ");hex(c.Eax);text(" ECX ");hex(c.Ecx);text(" EDX ");hex(c.Edx);text(" EBX ");hex(c.Ebx);text(" ESI ");hex(c.Esi);text(" EDI ");hex(c.Edi);text(" FLAGS ");hex(c.EFlags);text("\r\n");flush();}else failure("THREAD_CONTEXT_GET_FAILED");ResumeThread(h);}
static int thread_probe(const char*name){HANDLE h;DWORD a,status,code=0;probe_entered=0;a=GetTickCount();h=CreateThread(0,0,probe_thread,0,0,0);if(!h){failure("PROBE_CREATE_FAILED");return 0;}status=WaitForSingleObject(h,10000);GetExitCodeThread(h,&code);text("THREAD_PROBE ");text(name);text(" status ");hex(status);text(" exit ");hex(code);text(" entered ");hex(probe_entered);text(" elapsed_ms ");hex(GetTickCount()-a);text("\r\n");flush();if(status!=WAIT_OBJECT_0)thread_context(h);CloseHandle(h);return status==WAIT_OBJECT_0&&code==0x66&&probe_entered==1;}

typedef struct {DWORD id,fails;volatile DWORD completed;} THREADCASE;
static THREADCASE threads[4];
static DWORD WINAPI thread_test(void*p){THREADCASE*t=(THREADCASE*)p;DWORD i,index;FIELDS value;LARGE_INTEGER in;for(i=0;i<512;i++){index=(i+t->id)%VECTOR_COUNT;in.LowPart=vectors[index].lo;in.HighPart=(LONG)vectors[index].hi;function(&in,&value);if(!equal(&value,&expected[index],sizeof(value)))t->fails++;t->completed=i+1;}return 0;}
static void concurrent_tests(void){DWORD v,i,status,a,single,code,joined;HANDLE h[4];for(v=0;v<2;v++){if(!patch(v)){failure("THREAD_PATCH_FAILED");return;}for(i=0;i<4;i++){threads[i].id=i;threads[i].fails=0;threads[i].completed=0;h[i]=CreateThread(0,0,thread_test,&threads[i],0,0);if(!h[i]){failure("THREAD_CREATE_FAILED");ExitProcess(11);}}a=GetTickCount();status=WaitForMultipleObjects(4,h,TRUE,5000);text("THREAD_WAIT_ALL variant ");hex(v);text(" status ");hex(status);text(" elapsed_ms ");hex(GetTickCount()-a);text("\r\n");flush();joined=1;
for(i=0;i<4;i++){single=WaitForSingleObject(h[i],5000);GetExitCodeThread(h[i],&code);text("THREAD_RESULT variant ");hex(v);text(" index ");hex(i);text(" wait ");hex(single);text(" exit ");hex(code);text(" completed ");hex(threads[i].completed);text(" failures ");hex(threads[i].fails);text("\r\n");flush();if(single!=WAIT_OBJECT_0){joined=0;thread_context(h[i]);}if(threads[i].fails||threads[i].completed!=512)failure("THREAD_VALUE_OR_PROGRESS_FAILED");}
if(!joined){failure("THREAD_JOIN_FAILED");ExitProcess(12);}for(i=0;i<4;i++)CloseHandle(h[i]);}line("CONCURRENT_API_CALLS",4096);}
static void stepping_tests(void){DWORD variant,i,n,old_visits=0;FRAME frame;for(variant=0;variant<2;variant++){if(!patch(variant)){failure("STEP_PATCH_FAILED");return;}setinput(ORACLE_INDEX);step_count=0;step_entered=0;debug_mode=1;install_frame(&frame);frame.handler=(void*)handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");steptime(function,&input,output,&capture);__asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");debug_mode=0;n=0;
 for(i=0;i<step_count&&i<4;i++){text("STEP_PREFIX RVA ");hex(step_rvas[i]);text(" DR6 ");hex(step_dr6[i]);text(" DR7 ");hex(step_dr7[i]);text(" EFLAGS ");hex(step_flags[i]);text("\r\n");}text("STEP variant ");hex(variant);text(" events ");hex(step_count);text(" ROI");for(i=0;i<step_count;i++)if(step_rvas[i]>=WINDOW_RVA&&step_rvas[i]<WINDOW_RVA+WINDOW_BYTES){text(" ");hex(step_rvas[i]);if(step_rvas[i]!=(variant?new_starts[n%NEW_STARTS_COUNT]:old_starts[n%OLD_STARTS_COUNT]))failures++;n++;}text("\r\n");for(i=0;i<step_count;i++)if(step_rvas[i]>=WINDOW_RVA&&step_rvas[i]<WINDOW_RVA+WINDOW_BYTES){text("STEP_CONTEXT ");hex(step_rvas[i]);text(" DR6 ");hex(step_dr6[i]);text(" DR7 ");hex(step_dr7[i]);text(" EFLAGS ");hex(step_flags[i]);text("\r\n");}if(!n||n%(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT))failure("STEP_BOUNDARIES_FAILED");if(!variant)old_visits=n/OLD_STARTS_COUNT;else if(n/NEW_STARTS_COUNT!=old_visits)failure("STEP_VISITS_DIFFER");text("STEP_WINDOW_VISITS ");hex(variant);text(" count ");hex(n/(variant?NEW_STARTS_COUNT:OLD_STARTS_COUNT));text("\r\n");if(!equal(output,&expected[ORACLE_INDEX],sizeof(FIELDS)))failure("STEP_VALUE_FAILED");flush();}}
static DWORD WINAPI hw_thread(void*unused){FRAME frame;LARGE_INTEGER in;FIELDS fields;CAPTURE cap;(void)unused;in.LowPart=vectors[ORACLE_INDEX].lo;in.HighPart=(LONG)vectors[ORACLE_INDEX].hi;install_frame(&frame);frame.handler=(void*)handler;debug_mode=2;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");calltime(function,&in,&fields,&cap);__asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");if(!equal(&fields,&expected[ORACLE_INDEX],sizeof(FIELDS)))failures++;return 0;}
static void hardware_tests(void){DWORD variant,status;HANDLE h;CONTEXT c;for(variant=0;variant<2;variant++){if(!patch(variant)){failure("HW_PATCH_FAILED");return;}step_count=step_hits=0;h=CreateThread(0,0,hw_thread,0,CREATE_SUSPENDED,0);if(!h){failure("HW_THREAD_CREATE_FAILED");return;}c.ContextFlags=CONTEXT_DEBUG_REGISTERS;if(!GetThreadContext(h,&c))failure("HW_CONTEXT_GET_FAILED");else{c.Dr0=(DWORD)module+WINDOW_RVA;c.Dr7=(c.Dr7&~0x000f20ffUL)|1;c.Dr6&=~0x0000e00fUL;if(!SetThreadContext(h,&c))failure("HW_CONTEXT_SET_FAILED");}ResumeThread(h);status=WaitForSingleObject(h,120000);if(status!=WAIT_OBJECT_0){failure("HW_JOIN_FAILED");ExitProcess(13);}CloseHandle(h);debug_mode=0;text("HW_BREAK variant ");hex(variant);text(" hits ");hex(step_hits);if(step_count){text(" RVA ");hex(step_rvas[0]);text(" DR6 ");hex(step_dr6[0]);text(" DR7 ");hex(step_dr7[0]);text(" EFLAGS ");hex(step_flags[0]);}text("\r\n");flush();if(step_hits!=1||step_count!=1)failure("HW_BREAKPOINT_FAILED");}}
static void perf_tests(void){DWORD order[10]={0,0,0,1,1,0,1,0,0,1},k,i,a,b;FIELDS out;LARGE_INTEGER in;setinput(ORACLE_INDEX);in=input;SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);
 for(k=0;k<10;k++){if(!patch(order[k])){failure("PERF_PATCH_FAILED");break;}for(i=0;i<4096;i++)function(&in,&out);a=GetTickCount();for(i=0;i<1000000;i++)function(&in,&out);b=GetTickCount();text(k<2?"PERF_CONTROL variant ":"PERF variant ");hex(order[k]);text(" iterations ");hex(1000000);text(" milliseconds ");hex(b-a);text("\r\n");flush();if(!equal(&out,&expected[ORACLE_INDEX],sizeof(out)))failure("PERF_VALUE_FAILED");}
 SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_NORMAL);}
void WINAPI start(void){DWORD i;char actual[MAX_PATH];notify_suppressed=contains(GetCommandLineA(),"--notnotify");serial_only=contains(GetCommandLineA(),"--serial");rootpath(logpath,serial_only?"RTL66S2.TXT":notify_suppressed?"RTL66N2.TXT":"RTL66R4.TXT");rootpath(cowpath,"RTL66COW.BIN");GetWindowsDirectoryA(dllpath,MAX_PATH);lstrcatA(dllpath,"\\TEMP\\NT66.DLL");SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOOPENFILEERRORBOX|SEM_NOGPFAULTERRORBOX);logh=CreateFileA(logpath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logh==INVALID_HANDLE_VALUE)ExitProcess(2);
 text("RTL66 SOURCE_SERVER2003 HOST_WINDOWS2000 PRIVATE_API_EXPERIMENT\r\n");if(!serial_only&&!thread_probe("HOST_BEFORE_ALIAS")){failure("HOST_THREAD_BASELINE_FAILED");ExitProcess(15);}module=LoadLibraryA(dllpath);if(!module){failure("LOAD_FAILED");goto done;}GetModuleFileNameA(module,actual,MAX_PATH);line("MODULE_BASE",(DWORD)module);if((DWORD)module!=SOURCE_IMAGE_BASE||lstrcmpiA(actual,dllpath)){failure("MODULE_IDENTITY_FAILED");goto done;}function=(TIMEFN)GetProcAddress(module,"RtlTimeToTimeFields");if((DWORD)function!=(DWORD)module+API_RVA){failure("EXPORT_BINDING_FAILED");goto done;}
 fileh=CreateFileA(dllpath,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(fileh==INVALID_HANDLE_VALUE||!bind_text(0)){failure("SOURCE_TEXT_BIND_FAILED");goto done;}line("SOURCE_TEXT_BIND_PASS",TEXT_BYTES);if(notify_suppressed){typedef BOOL(WINAPI*DISABLE)(HMODULE);DISABLE disable=(DISABLE)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"DisableThreadLibraryCalls");if(!disable||!disable(module)){failure("ALIAS_THREAD_CALLOUT_SUPPRESSION_FAILED");goto done;}line("PRIVATE_ALIAS_THREAD_CALLOUTS_SUPPRESSED",1);}if(!serial_only&&!thread_probe("AFTER_ALIAS_BIND")){failure("ALIAS_THREAD_BASELINE_FAILED");ExitProcess(15);}data=(BYTE*)VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);output=(FIELDS*)VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);codepage=(BYTE*)module+(WINDOW_RVA&~4095);if(!data||!output||!pin()){failure("DOMAIN_PIN_OR_ALLOCATION_FAILED");goto done;}line("CODE_PAGE_LOCKED",(DWORD)codepage);
 normal_tests();if(failures)goto restore;fault_tests();if(failures)goto restore;cow_tests();if(failures)goto restore;if(serial_only){line("SERIAL_ONLY_NO_CONCURRENCY_OR_HARDWARE_BREAKPOINT_CERTIFICATE",1);perf_tests();if(!failures)stepping_tests();goto restore;}if(!thread_probe("AFTER_FAULT_COW")){failure("POST_FAULT_THREAD_BASELINE_FAILED");ExitProcess(15);}concurrent_tests();if(failures)goto restore;perf_tests();if(failures)goto restore;stepping_tests();hardware_tests();
restore:if(!patch(0)||!bind_text(0))failure("SOURCE_RESTORE_BIND_FAILED");else line("SOURCE_TEXT_RESTORED_PASS",TEXT_BYTES);
done:line("FAILURES",failures);text(failures?"REJECTED\r\n":"COMPLETE\r\n");flush();if(pinned)VirtualUnlock(codepage,4096);if(fileh&&fileh!=INVALID_HANDLE_VALUE)CloseHandle(fileh);if(module)FreeLibrary(module);if(data)VirtualFree(data,0,MEM_RELEASE);if(output)VirtualFree(output,0,MEM_RELEASE);CloseHandle(logh);i=failures;ExitProcess(i?3:0);}
