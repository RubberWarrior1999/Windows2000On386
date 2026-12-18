#include <windows.h>
#include "consumer_fragments_v65.h"

typedef void* (WINAPI *CONSUMER)(void*);
typedef LONG (WINAPI *ATOMIC)(volatile LONG*);
typedef struct {DWORD level,rep,order,slot,variant,n,count,ms;ULONGLONG qpc,cpu;} ROW;
volatile DWORD v65_phase[8];
static BYTE *code,*object,*datum;static CONSUMER fn;static ATOMIC increment;
static DWORD failures,used,completed_A,completed_B,guard_count,debug_count,guard_armed,debug_armed,ro_mode;
static DWORD repair_armed,repair_count,repair_eip,repair_eax,repair_flags;static BYTE *repair_page;static BYTE *guard_page;static ROW rows[128];static HANDLE logfd;static char buffer[4096];static DWORD fill;
static void text(const char*s){DWORD n;while(*s){buffer[fill++]=*s++;if(fill==4096||buffer[fill-1]=='\n'){if(!WriteFile(logfd,buffer,fill,&n,0)||n!=fill)ExitProcess(99);fill=0;}}}
static void hex(DWORD n){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[n&15];n>>=4;}b[8]=0;text(b);}
static void h64(ULONGLONG n){hex((DWORD)(n>>32));hex((DWORD)n);}
static void put(void*p,DWORD v){*(DWORD*)p=v;}
static DWORD get(void*p){return *(DWORD*)p;}
static void copy(BYTE*d,const BYTE*s,DWORD n){while(n--)*d++=*s++;}
static BOOL contains(const char*s,const char*t){const char*a,*b;for(;*s;s++){for(a=s,b=t;*b&&*a==*b;a++,b++);if(!*b)return TRUE;}return FALSE;}
static ULONGLONG ft(FILETIME f){return ((ULONGLONG)f.dwHighDateTime<<32)|f.dwLowDateTime;}
static ULONGLONG cpu(void){FILETIME c,e,k,u;if(!GetThreadTimes(GetCurrentThread(),&c,&e,&k,&u)){failures++;return 0;}return ft(k)+ft(u);}
static void reset(BYTE*o,DWORD n,DWORD cold){put(o+12,n);put(o+20,(DWORD)datum);put(datum+0x40,7);datum[12]=(BYTE)(cold?4:0);}
static void choose(DWORD native){DWORD ignored;BYTE*p=code+0xd56a;if(!VirtualProtect(code+0xd000,4096,PAGE_READWRITE,&ignored))ExitProcess(91);copy(p,native?window_B:window_A,6);if(!VirtualProtect(code+0xd000,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),p,6))ExitProcess(92);}
static void call_many(BYTE*o,DWORD n,DWORD variant){DWORD i;void*result=0;for(i=0;i<n;i++)result=fn(o);if(variant)completed_B+=n;else completed_A+=n;if(result!=datum)failures++;}
static void note(DWORD variant){if(variant)completed_B++;else completed_A++;}
static void fatal(const char*reason){text(reason);text("\nV65 LAB FAIL\n");FlushFileBuffers(logfd);v65_phase[7]=++failures;v65_phase[1]=0x65d00d;for(;;)Sleep(1000);}
static LONG WINAPI filter(EXCEPTION_POINTERS*p){
    DWORD code_exception=p->ExceptionRecord->ExceptionCode;DWORD ea=p->ExceptionRecord->NumberParameters>1?(DWORD)p->ExceptionRecord->ExceptionInformation[1]:0;
    if(guard_armed&&code_exception==0x80000001&&ea>=(DWORD)guard_page&&ea<(DWORD)guard_page+4096){guard_count++;return EXCEPTION_CONTINUE_EXECUTION;}
    if(debug_armed&&code_exception==EXCEPTION_SINGLE_STEP&&p->ContextRecord->Eip==(DWORD)code+0xd55c){debug_count++;p->ContextRecord->Dr7=0;p->ContextRecord->Dr6=0;p->ContextRecord->EFlags|=0x10000;return EXCEPTION_CONTINUE_EXECUTION;}
    if(repair_armed&&code_exception==EXCEPTION_ACCESS_VIOLATION&&
        ea>=(DWORD)repair_page&&ea<(DWORD)repair_page+4096&&
        p->ContextRecord->Eip==(DWORD)code+(repair_armed==1?0xd570:0xd573)){
        DWORD old;repair_count++;repair_eip=p->ContextRecord->Eip;
        repair_eax=p->ContextRecord->Eax;repair_flags=p->ContextRecord->EFlags;
        if(repair_count!=1||!VirtualProtect(repair_page,4096,PAGE_READWRITE,&old))
            return EXCEPTION_CONTINUE_SEARCH;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if(ro_mode){text("RO_EXCEPTION code ");hex(code_exception);text(" ea ");hex(ea);text(" eip ");hex(p->ContextRecord->Eip);text(" eax ");hex(p->ContextRecord->Eax);text(" flags ");hex(p->ContextRecord->EFlags);text("\n");FlushFileBuffers(logfd);CloseHandle(logfd);ExitProcess(code_exception);}
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI worker(void*arg){DWORD i;for(i=0;i<512;i++)if(fn(object)!=datum)return 1;return 0;}
static DWORD WINAPI debug_worker(void*arg){return fn(object)==datum?0:1;}
static DWORD child(char*command){STARTUPINFOA si;PROCESS_INFORMATION pi;DWORD i,exit_code=0,wait;for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;if(!CreateProcessA(0,command,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi)){failures++;return 0;}wait=WaitForSingleObject(pi.hProcess,120000);if(wait!=WAIT_OBJECT_0){TerminateProcess(pi.hProcess,0x650bad);failures++;}if(!GetExitCodeProcess(pi.hProcess,&exit_code))failures++;CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return exit_code;}

void WINAPI start(void){
    DWORD i,j,variant,ignored,seed,level,rep,order,slot,begin_ms,code_exit;WORD cs;FILETIME created,exited,kernel,user;LARGE_INTEGER freq,a,b;ULONGLONG minimum=(ULONGLONG)-1,maximum=0,quantum=(ULONGLONG)-1,c0,c1;
    char windows[260],self[512],command[1024],path[]="?:\\B65LAB.TXT",faultpath[]="?:\\B65ROA.TXT",pit[]="?:\\B65PIT.EXE";HANDLE threads[2],mapping;BYTE*shared,*cow,*fresh;CONTEXT context;
    static const DWORD values[8]={0,1,2,0x7ffffffe,0x7fffffff,0x80000000,0xfffffffe,0xffffffff};static const DWORD sizes[3]={64,256,1024};static const BYTE orders[3][4]={{0,0,0,0},{0,1,1,0},{1,0,0,1}};
    GetWindowsDirectoryA(windows,260);path[0]=faultpath[0]=pit[0]=windows[0];GetModuleFileNameA(0,self,512);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(contains(GetCommandLineA(),"/roA"))ro_mode=1;if(contains(GetCommandLineA(),"/roB"))ro_mode=2;
    if(ro_mode){faultpath[8]=ro_mode==1?'A':'B';logfd=CreateFileA(faultpath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_FLAG_WRITE_THROUGH,0);}else logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_FLAG_WRITE_THROUGH,0);
    if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);SetUnhandledExceptionFilter(filter);__asm__ volatile("mov %%cs,%0":"=r"(cs));if((cs&3)!=3)ExitProcess(97);
    increment=(ATOMIC)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement");if(!increment)ExitProcess(96);
    code=VirtualAlloc((void*)0x42000000,0x20000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);object=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,64);datum=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,128);if(code!=(BYTE*)0x42000000||!object||!datum)ExitProcess(95);
    copy(code+0xd55c,function_A,sizeof(function_A));copy(code+0x13577,cold_A,sizeof(cold_A));put(code+0x1200,(DWORD)increment);put(code+0xd566,(DWORD)code+0x1200);fn=(CONSUMER)(code+0xd55c);
    if(!VirtualProtect(code+0xd000,4096,PAGE_EXECUTE_READ,&ignored)||!VirtualProtect(code+0x13000,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,0x20000))ExitProcess(94);
    if(ro_mode){BYTE*p=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);reset(p,0,0);choose(ro_mode==2);if(!VirtualProtect(p,4096,PAGE_READONLY,&ignored))ExitProcess(93);fn(p);text("RO_UNEXPECTED_SUCCESS\n");FlushFileBuffers(logfd);ExitProcess(1);}
    v65_phase[0]=0x43a0d00d;v65_phase[1]=1;v65_phase[2]=GetCurrentProcessId();v65_phase[3]=GetCurrentThreadId();__asm__ volatile("movl %%fs:0x18,%0":"=r"(v65_phase[4]));GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user);v65_phase[5]=created.dwLowDateTime;v65_phase[6]=created.dwHighDateTime;
    text("V65 OWNED CONSUMER BEGIN pid ");hex(v65_phase[2]);text(" tid ");hex(v65_phase[3]);text(" creation ");hex(created.dwHighDateTime);hex(created.dwLowDateTime);text(" cs ");hex(cs);text(" API ");hex((DWORD)increment);text("\nAPI_BYTES ");for(i=0;i<17;i++)hex(((BYTE*)increment)[i]);text("\n");
    for(variant=0;variant<2;variant++){
        choose(variant);v65_phase[1]=2+variant;
        for(seed=0;seed<8;seed++)for(j=0;j<2;j++){void*result;reset(object,values[seed],j);result=fn(object);if(variant)completed_B++;else completed_A++;if(get(object+12)!=values[seed]+1||get(datum+0x40)!=(j?8:7)||result!=(j?(void*)8:(void*)datum))failures++;}
        reset(object,0,0);for(i=0;i<2;i++)threads[i]=CreateThread(0,0,worker,(void*)variant,0,0);for(i=0;i<2;i++){if(!threads[i]||WaitForSingleObject(threads[i],120000)!=WAIT_OBJECT_0)fatal("THREAD_INCOMPLETE; NO FURTHER CODE REWRITE");else{if(!GetExitCodeThread(threads[i],&code_exit)||code_exit)failures++;CloseHandle(threads[i]);}}if(variant)completed_B+=1024;else completed_A+=1024;if(get(object+12)!=1024)failures++;
        mapping=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,4096,0);shared=mapping?MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,4096):0;if(!shared){failures++;}else{reset(shared,0,0);cow=MapViewOfFile(mapping,FILE_MAP_COPY,0,0,4096);if(!cow)failures++;else{fn(cow);note(variant);if(get(cow+12)!=1||get(shared+12)!=0)failures++;UnmapViewOfFile(cow);}UnmapViewOfFile(shared);}if(mapping)CloseHandle(mapping);
        fresh=VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!fresh)failures++;else{BYTE*o=fresh+0xfec;put(o+20,(DWORD)datum);datum[12]=0;fn(o);note(variant);if(get(o+12)!=1)failures++;VirtualFree(fresh,0,MEM_RELEASE);}
        guard_page=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!guard_page)failures++;else{reset(guard_page,0,0);guard_count=0;guard_armed=1;if(!VirtualProtect(guard_page,4096,PAGE_READWRITE|PAGE_GUARD,&ignored))failures++;else{fn(guard_page);note(variant);}guard_armed=0;if(guard_count!=1||get(guard_page+12)!=1)failures++;text("GUARD variant ");hex(variant);text(" exceptions ");hex(guard_count);text(" count ");hex(get(guard_page+12));text("\n");VirtualFree(guard_page,0,MEM_RELEASE);}
        reset(object,0,0);debug_count=0;debug_armed=1;threads[0]=CreateThread(0,0,debug_worker,(void*)variant,CREATE_SUSPENDED,0);if(!threads[0])fatal("DEBUG_THREAD_CREATE_FAILED");else{for(i=0;i<sizeof(context);i++)((BYTE*)&context)[i]=0;context.ContextFlags=CONTEXT_DEBUG_REGISTERS;context.Dr0=(DWORD)fn;context.Dr7=1;if(!SetThreadContext(threads[0],&context)||ResumeThread(threads[0])==0xffffffff||WaitForSingleObject(threads[0],120000)!=WAIT_OBJECT_0)fatal("DEBUG_THREAD_INCOMPLETE");if(!GetExitCodeThread(threads[0],&code_exit)||code_exit)failures++;note(variant);CloseHandle(threads[0]);}debug_armed=0;if(debug_count!=1||get(object+12)!=1)failures++;text("DEBUG variant ");hex(variant);text(" exceptions ");hex(debug_count);text("\n");
        {DWORD mode;for(mode=1;mode<=2;mode++){
            BYTE*region=VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
            BYTE*saved_datum=datum;BYTE*o;
            if(!region)fatal("REPAIR_ALLOCATION_FAILED");
            o=mode==1?region+0xfec:object;
            if(mode==2)datum=region+4096;
            reset(o,0x7fffffff,0);repair_page=region+4096;repair_count=0;repair_armed=mode;
            if(!VirtualProtect(repair_page,4096,PAGE_NOACCESS,&ignored))fatal("REPAIR_PROTECT_FAILED");
            {void*returned;
            __asm__ volatile("movl $0x13579bdf,%%eax;stc;pushl %1;call *%2"
                :"=&a"(returned):"r"(o),"r"(fn):"ecx","edx","cc","memory");
            if(returned!=datum)failures++;}note(variant);repair_armed=0;
            if(repair_count!=1||get(o+12)!=0x80000000)failures++;
            text("RECOVERY variant ");hex(variant);text(" mode ");hex(mode);
            text(" faults ");hex(repair_count);text(" counter ");hex(get(o+12));
            text(" eip ");hex(repair_eip);text(" eax ");hex(repair_eax);
            text(" flags ");hex(repair_flags);text("\n");
            datum=saved_datum;VirtualFree(region,0,MEM_RELEASE);
        }}
        lstrcpyA(command,"\"");lstrcatA(command,self);lstrcatA(command,variant?"\" /roB":"\" /roA");code_exit=child(command);text("READONLY variant ");hex(variant);text(" exit ");hex(code_exit);text("\n");if(code_exit!=0xc0000005)failures++;
        text("FUNCTIONAL variant ");hex(variant);text(" failures ");hex(failures);text("\n");FlushFileBuffers(logfd);
    }
    if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))fatal("PRIORITY_FAILED");
    text("PRIORITY class ");hex(GetPriorityClass(GetCurrentProcess()));text(" thread ");hex(GetThreadPriority(GetCurrentThread()));text("\n");
    v65_phase[1]=4;if(!QueryPerformanceFrequency(&freq)||freq.QuadPart<=0)ExitProcess(90);
    for(i=0;i<128;i++){ULONGLONG d;QueryPerformanceCounter(&a);QueryPerformanceCounter(&b);d=(ULONGLONG)(b.QuadPart-a.QuadPart);if(d<minimum)minimum=d;if(d>maximum)maximum=d;if(d&&d<quantum)quantum=d;}
    for(level=0;level<3;level++)for(rep=0;rep<3;rep++)for(order=0;order<3;order++)for(slot=0;slot<4;slot++){
        ROW*r=&rows[used];void*result=0;variant=orders[order][slot];choose(variant);reset(object,0,0);call_many(object,16,variant);reset(object,0,0);
        r->level=level;r->rep=rep;r->order=order;r->slot=slot;r->variant=variant;r->n=sizes[level];c0=cpu();begin_ms=GetTickCount();QueryPerformanceCounter(&a);for(j=0;j<sizes[level];j++)result=fn(object);QueryPerformanceCounter(&b);r->ms=GetTickCount()-begin_ms;c1=cpu();r->cpu=c1-c0;r->qpc=(ULONGLONG)(b.QuadPart-a.QuadPart);r->count=get(object+12);if(variant)completed_B+=sizes[level];else completed_A+=sizes[level];if(result!=datum||r->count!=sizes[level])failures++;used++;
    }
    text("CLOCK hz ");h64((ULONGLONG)freq.QuadPart);text(" minimum_pair ");h64(minimum);text(" maximum_pair ");h64(maximum);text(" smallest_positive_pair ");h64(quantum);text("\n");
    for(i=0;i<used;i++){ROW*r=&rows[i];text("ROW level ");hex(r->level);text(" rep ");hex(r->rep);text(" order ");hex(r->order);text(" slot ");hex(r->slot);text(" variant ");hex(r->variant);text(" n ");hex(r->n);text(" count ");hex(r->count);text(" qpc ");h64(r->qpc);text(" cpu100 ");h64(r->cpu);text(" ms ");hex(r->ms);text("\n");}
    text("COMPLETED owned_A ");hex(completed_A);text(" owned_B ");hex(completed_B);text("\n");FlushFileBuffers(logfd);code_exit=child(pit);text("PIT_CLIENT exit ");hex(code_exit);text("\n");if(code_exit)failures++;
    text("DONE rows ");hex(used);text(" failures ");hex(failures);text("\n");text(failures?"V65 LAB FAIL\n":"V65 LAB PASS\n");FlushFileBuffers(logfd);CloseHandle(logfd);v65_phase[7]=failures;v65_phase[1]=0x65d00d;for(;;)Sleep(1000);
}
