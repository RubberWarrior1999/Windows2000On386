/* v62-r7: process-private COW only. Counted passes and timed passes are separate. */
#include <windows.h>
#include <tlhelp32.h>

typedef struct FRAME { struct FRAME *previous; void *handler; } FRAME;
typedef struct SAMPLE {
    LARGE_INTEGER counter;
    DWORD tick;
    FILETIME process_kernel,process_user,thread_kernel,thread_user;
    IO_COUNTERS io;
} SAMPLE;
static HANDLE logfd=INVALID_HANDLE_VALUE;
static DWORD failures,phase,hits,steps,pending_step,counting,first_length;
static DWORD bp_state[10],db_state[10];
static BYTE *site,first;
static const BYTE original[8]={0x83,0xe6,0x03,0xf7,0xde,0x83,0xe6,0x03};
static const BYTE alternative[8]={0xf7,0xde,0x81,0xe6,0x03,0,0,0};
static char resource_path[]="?:\\B62RT.EXE",parent_log[]="?:\\B62KT.TXT",child_log[]="?:\\B62KC.TXT";
static char linebuf[2048];
static DWORD linelen;

static void text(const char *s){
    DWORD w;
    while(*s){char c=*s++;linebuf[linelen++]=c;
        if(c=='\n'||linelen==sizeof(linebuf)){
            if(!WriteFile(logfd,linebuf,linelen,&w,0)||w!=linelen||!FlushFileBuffers(logfd))ExitProcess(99);
            linelen=0;
        }
    }
}
static void hex(DWORD v){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[v&15];v>>=4;}b[8]=0;text(b);}
static void hex64(ULONGLONG v){hex((DWORD)(v>>32));hex((DWORD)v);}
static void zero(void *p,DWORD n){BYTE *b=p;while(n--)*b++=0;}
static BOOL equal(const BYTE *a,const BYTE *b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static ULONGLONG ft(FILETIME t){return ((ULONGLONG)t.dwHighDateTime<<32)|t.dwLowDateTime;}
static void error(const char *where){DWORD code=GetLastError();failures++;text("ERROR ");text(where);text(" phase ");hex(phase);text(" code ");hex(code);text("\r\n");}
static void state(DWORD *a,CONTEXT *c){
    a[0]=c->Eax;a[1]=c->Ecx;a[2]=c->Edx;a[3]=c->Ebx;a[4]=c->Esp;
    a[5]=c->Ebp;a[6]=c->Esi;a[7]=c->Edi;a[8]=c->Eip;a[9]=c->EFlags;
}
static int __cdecl handler(EXCEPTION_RECORD *r,void *frame,CONTEXT *c,void *dispatcher){
    (void)frame;(void)dispatcher;
    if(!counting)return 1;
    if(r->ExceptionCode==EXCEPTION_BREAKPOINT&&r->ExceptionAddress==(void*)site){
        if(pending_step||(c->EFlags&0x100)){failures++;return 1;}
        hits++;if(hits==1)state(bp_state,c);
        *site=first;FlushInstructionCache(GetCurrentProcess(),site,8);
        pending_step=1;c->Eip=(DWORD)site;c->EFlags|=0x100;return 0;
    }
    if(r->ExceptionCode==EXCEPTION_SINGLE_STEP&&pending_step&&c->Eip==(DWORD)(site+first_length)){
        /* Record the delivered flags; do not assume the kernel's TF delivery policy. */
        steps++;if(steps==1)state(db_state,c);
        *site=0xcc;FlushInstructionCache(GetCurrentProcess(),site,8);
        pending_step=0;c->EFlags&=~0x100;return 0;
    }
    return 1;
}
static BOOL single_thread(void){
    HANDLE h=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);THREADENTRY32 t;DWORD count=0;
    if(h==INVALID_HANDLE_VALUE)return FALSE;
    zero(&t,sizeof(t));t.dwSize=sizeof(t);
    if(Thread32First(h,&t))do{if(t.th32OwnerProcessID==GetCurrentProcessId())count++;t.dwSize=sizeof(t);}while(Thread32Next(h,&t));
    CloseHandle(h);return count==1;
}
static BOOL check_resource(HMODULE m,LPCSTR name,const BYTE *want,DWORD n){
    HRSRC r=FindResourceExA(m,MAKEINTRESOURCEA(10),name,0x409);HGLOBAL data;BYTE *bytes;
    if(!r||SizeofResource(m,r)!=n)return FALSE;
    data=LoadResource(m,r);bytes=data?(BYTE*)LockResource(data):0;
    return bytes&&equal(bytes,want,n);
}
static void resources(const char *self,DWORD cases){
    DWORD n,j;BYTE a[64],b[128];HANDLE update;HMODULE m;BOOL ok;
    for(n=0;n<cases;n++){
        for(j=0;j<sizeof(a);j++)a[j]=(BYTE)(j*17+n);
        for(j=0;j<sizeof(b);j++)b[j]=(BYTE)(j^n^0xa5);
        if(!CopyFileA(self,resource_path,FALSE)){error("COPY");continue;}
        update=BeginUpdateResourceA(resource_path,TRUE);
        if(!update){error("BEGIN_UPDATE");continue;}
        ok=UpdateResourceA(update,MAKEINTRESOURCEA(10),MAKEINTRESOURCEA(101),0x409,a,n+1);
        ok=UpdateResourceA(update,MAKEINTRESOURCEA(10),"V62_NAME",0x409,b,n*7+1)&&ok;
        if(!EndUpdateResourceA(update,!ok)||!ok){error("UPDATE_OR_END");continue;}
        m=LoadLibraryExA(resource_path,0,LOAD_LIBRARY_AS_DATAFILE);
        if(!m){error("LOAD_RESOURCE_FILE");continue;}
        if(!check_resource(m,MAKEINTRESOURCEA(101),a,n+1)||!check_resource(m,"V62_NAME",b,n*7+1))error("RESOURCE_CONTENT");
        FreeLibrary(m);
    }
}
static void child_test(const char *self){
    STARTUPINFOA si;PROCESS_INFORMATION pi;char cmd[600];DWORD code;
    zero(&si,sizeof(si));zero(&pi,sizeof(pi));si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
    lstrcpyA(cmd,"\"");lstrcatA(cmd,self);lstrcatA(cmd,"\" -child");
    if(!CreateProcessA(0,cmd,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi)){error("CHILD_CREATE");return;}
    if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)failures++;
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    text("CHILD_COW failures ");hex(failures);text("\r\n");
}
static BOOL sample(SAMPLE *s,BOOL end){
    FILETIME created,exited;
    if(end&&!QueryPerformanceCounter(&s->counter))return FALSE;
    s->tick=GetTickCount();
    if(!GetThreadTimes(GetCurrentThread(),&created,&exited,&s->thread_kernel,&s->thread_user))return FALSE;
    if(!GetProcessTimes(GetCurrentProcess(),&created,&exited,&s->process_kernel,&s->process_user))return FALSE;
    if(!GetProcessIoCounters(GetCurrentProcess(),&s->io))return FALSE;
    if(!end&&!QueryPerformanceCounter(&s->counter))return FALSE;
    return TRUE;
}
static void delta(const char *name,ULONGLONG before,ULONGLONG after){
    text(name);if(after<before){text("NONMONOTONIC");failures++;}else hex64(after-before);
}
static void timing(SAMPLE *a,SAMPLE *b){
    text("TIMING phase ");hex(phase);text(" variant ");text(phase==2?"B":"A");text(" cases 00000008");
    delta(" qpc ",(ULONGLONG)a->counter.QuadPart,(ULONGLONG)b->counter.QuadPart);
    text(" ticks_ms ");hex(b->tick-a->tick);
    delta(" thread_kernel_100ns ",ft(a->thread_kernel),ft(b->thread_kernel));
    delta(" thread_user_100ns ",ft(a->thread_user),ft(b->thread_user));
    delta(" process_kernel_100ns ",ft(a->process_kernel),ft(b->process_kernel));
    delta(" process_user_100ns ",ft(a->process_user),ft(b->process_user));
    delta(" read_ops ",a->io.ReadOperationCount,b->io.ReadOperationCount);
    delta(" write_ops ",a->io.WriteOperationCount,b->io.WriteOperationCount);
    delta(" other_ops ",a->io.OtherOperationCount,b->io.OtherOperationCount);
    delta(" read_bytes ",a->io.ReadTransferCount,b->io.ReadTransferCount);
    delta(" write_bytes ",a->io.WriteTransferCount,b->io.WriteTransferCount);
    text(" breakpoints_during_timing ");hex(hits);text(" failures ");hex(failures);text("\r\n");
}
static void counted(const char *self,const BYTE *body){
    FRAME frame;DWORD j;
    first=body[0];first_length=phase==2?2:3;hits=steps=pending_step=0;counting=1;
    *site=0xcc;FlushInstructionCache(GetCurrentProcess(),site,8);
    __asm__ volatile("movl %%fs:0,%0":"=r"(frame.previous));
    frame.handler=(void*)handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");
    resources(self,2);
    __asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");
    counting=0;*site=first;FlushInstructionCache(GetCurrentProcess(),site,8);
    if(!hits||hits!=steps||pending_step||!equal(site,body,8))failures++;
    text("COUNT phase ");hex(phase);text(" cases 00000002 bp ");hex(hits);text(" db ");hex(steps);text(" pending ");hex(pending_step);text(" failures ");hex(failures);text("\r\n");
    text("FIRST_BP_GPR_EIP_EFLAGS");for(j=0;j<10;j++){text(" ");hex(bp_state[j]);}text("\r\n");
    text("FIRST_DB_GPR_EIP_EFLAGS");for(j=0;j<10;j++){text(" ");hex(db_state[j]);}text("\r\n");
}
void WINAPI start(void){
    BYTE *kernel=(BYTE*)GetModuleHandleA("KERNEL32.DLL");
    char self[500],windows[260],*line=GetCommandLineA();
    DWORD i,j,old,ignored,child=0;LARGE_INTEGER frequency,a,b;ULONGLONG minimum=(ULONGLONG)-1,maximum=0;
    SAMPLE before,after;
    if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);
    resource_path[0]=parent_log[0]=child_log[0]=windows[0];site=kernel+0x36371;
    for(i=0;line[i];i++)if(line[i]=='-'&&line[i+1]=='c'&&line[i+2]=='h'){child=1;break;}
    if(child){
        logfd=CreateFileA(child_log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
        if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);
        i=equal(site,original,8);text(i?"CHILD ORIGINAL BYTES PASS\r\n":"CHILD ORIGINAL BYTES FAIL\r\n");
        CloseHandle(logfd);ExitProcess(i?0:1);
    }
    logfd=CreateFileA(parent_log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);
    text("V62 R7 KERNEL32 AABA BEGIN\r\n");
    if(IsDebuggerPresent()||!GetModuleFileNameA(0,self,sizeof(self))||!equal(site,original,8)||!single_thread()){
        text("SOURCE_OR_THREAD_OR_DEBUG_CONTRACT_FAILED\r\n");ExitProcess(2);
    }
    if(!QueryPerformanceFrequency(&frequency)||frequency.QuadPart<=0){text("NO_QPC\r\n");ExitProcess(4);}
    for(i=0;i<32;i++){
        ULONGLONG d;
        if(!QueryPerformanceCounter(&a)||!QueryPerformanceCounter(&b)||b.QuadPart<a.QuadPart)ExitProcess(5);
        d=(ULONGLONG)(b.QuadPart-a.QuadPart);if(d<minimum)minimum=d;if(d>maximum)maximum=d;
    }
    text("CLOCK qpc_hz ");hex64((ULONGLONG)frequency.QuadPart);text(" empty_pair_min ");hex64(minimum);text(" empty_pair_max ");hex64(maximum);text("\r\n");
    if(!VirtualProtect(site,8,PAGE_EXECUTE_READWRITE,&old)){text("PROTECTION_FAILED\r\n");ExitProcess(3);}
    for(i=0;i<8;i++)site[i]=alternative[i];FlushInstructionCache(GetCurrentProcess(),site,8);
    child_test(self);
    for(i=0;i<8;i++)site[i]=original[i];FlushInstructionCache(GetCurrentProcess(),site,8);
    resources(self,2);text("WARMUP cases 00000002 failures ");hex(failures);text("\r\n");
    for(phase=0;phase<4;phase++){
        const BYTE *body=phase==2?alternative:original;
        if(!single_thread()){failures++;break;}
        for(j=0;j<8;j++)site[j]=body[j];FlushInstructionCache(GetCurrentProcess(),site,8);
        counted(self,body);
        if(!equal(site,body,8)||pending_step){failures++;break;}
        hits=steps=0;
        if(!sample(&before,FALSE)){error("SAMPLE_BEFORE");break;}
        resources(self,8);
        if(!sample(&after,TRUE)){error("SAMPLE_AFTER");break;}
        if(counting||hits||steps||!equal(site,body,8))failures++;
        timing(&before,&after);
    }
    for(i=0;i<8;i++)site[i]=original[i];FlushInstructionCache(GetCurrentProcess(),site,8);
    if(!VirtualProtect(site,8,old,&ignored))failures++;
    text("RESTORED original_bytes ");hex(equal(site,original,8));text(" failures ");hex(failures);text("\r\n");
    text(failures?"V62 R7 AABA FAIL\r\n":"V62 R7 AABA PASS\r\n");
    CloseHandle(logfd);ExitProcess(failures?1:0);
}
