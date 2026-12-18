#include <windows.h>
#include "msvcrt_live_bytes_v66.h"

volatile DWORD v66_phase[16];
volatile DWORD v67_ready[4];
DWORD v66_rows[48][32];
static DWORD failures;
static HMODULE modules[2];
typedef DWORD (__cdecl *HELPER)(DWORD);
typedef unsigned (__cdecl *CONTROL)(unsigned,unsigned);
static HELPER helpers[2];
static DWORD repair_page,repair_old,repair_armed,repair_count,debug_armed,debug_count;

extern void __cdecl call_context(void*,DWORD,DWORD,DWORD*);
/* A legitimate C caller's own committed stack. The post-call MOV/ADD is the
 * exact caller sequence used in the symbolic composition, including flags. */
__asm__(
".text\n.globl _call_context\n_call_context:\n"
"pushfl\npushal\nsubl $48,%esp\n"
"movl 88(%esp),%eax\nmovl %eax,4(%esp)\n"
"movl 92(%esp),%eax\nmovl %eax,(%esp)\n"
"movl 100(%esp),%eax\nmovl %eax,12(%esp)\n"
"movl 96(%esp),%eax\nmovl %eax,20(%esp)\n"
"movl %eax,%ebx\nmovl %eax,%ecx\nmovl %eax,%edx\n"
"movl %eax,%esi\nmovl %eax,%edi\nmovl %eax,%ebp\n"
"pushl $0x202\npopfl\ncall *4(%esp)\n"
"movl 20(%esp),%ecx\naddl $4,%esp\npushfl\npushal\n"
"movl 44(%esp),%edi\nmovl %esp,%esi\nmovl $9,%ecx\ncld\nrep movsl\n"
"addl $80,%esp\npopal\npopfl\nret\n");

static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static void seal(void){DWORD i;for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}}
static DWORD equal(const DWORD*a,const DWORD*b){DWORD i;for(i=0;i<9;i++)if(a[i]!=b[i])return FALSE;return TRUE;}
static void __attribute__((noinline)) checkpoint(DWORD phase){
    seal();v66_phase[7]=failures;v66_phase[1]=phase;
    __asm__ volatile(".globl _v66_checkpoint_ready\n_v66_checkpoint_ready:":::"memory");
    v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;
    Sleep(45000);v67_ready[3]=0;
}

static LONG WINAPI handler(EXCEPTION_POINTERS*p){
    DWORD old;
    if(repair_armed&&p->ExceptionRecord->ExceptionCode==EXCEPTION_ACCESS_VIOLATION&&
       p->ContextRecord->Eip>=repair_page&&p->ContextRecord->Eip<repair_page+4096){
        repair_count++;if(repair_count!=1||!VirtualProtect((void*)repair_page,4096,repair_old,&old))return EXCEPTION_CONTINUE_SEARCH;
        if(debug_armed)p->ContextRecord->EFlags|=0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if(debug_armed&&p->ExceptionRecord->ExceptionCode==EXCEPTION_SINGLE_STEP){
        DWORD i,pc=p->ContextRecord->Eip;BOOL owned=FALSE;
        for(i=0;i<2;i++)if(pc>(DWORD)helpers[i]&&pc<(DWORD)helpers[i]+16)owned=TRUE;
        if(!owned)return EXCEPTION_CONTINUE_SEARCH;
        debug_count++;p->ContextRecord->EFlags&=~0x100;debug_armed=0;return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD live_bytes(DWORD which){
    DWORD i,hash=2166136261u;const BYTE_SPEC *spec=which?modified_bytes:original_bytes;
    DWORD count=which?sizeof(modified_bytes)/sizeof(modified_bytes[0]):sizeof(original_bytes)/sizeof(original_bytes[0]);
    for(i=0;i<count;i++){
        BYTE value=*((BYTE*)modules[which]+spec[i].rva);
        if(value!=spec[i].value){failures++;v66_rows[0][12+which]++;}
        hash=(hash^value)*16777619u;
    }
    return hash;
}

static void exhaustive(void){
    DWORD a[9],b[9],word,seed;DWORD*r=v66_rows[1];r[1]=1;
    for(word=0;word<65536;word++){
        seed=0x13579bdfu+word*0x10101u;call_context(helpers[0],word,seed,a);call_context(helpers[1],word,seed,b);
        r[2]++;if(!equal(a,b)){if(!r[3]){r[4]=word;r[5]=a[7];r[6]=b[7];r[7]=a[8];r[8]=b[8];}r[3]++;failures++;}
        v66_phase[8]=word+1;
    }
}

static DWORD WINAPI worker(void*arg){
    DWORD id=(DWORD)arg,a[9],b[9],i,word,seed;DWORD*r=v66_rows[2+id];r[1]=2;r[4]=GetCurrentThreadId();
    for(i=0;i<4096;i++){
        word=(i*17+id*7919)&65535;seed=0xdead0000u+id*0x11111111u+i;
        call_context(helpers[0],word,seed,a);call_context(helpers[1],word,seed,b);r[2]++;
        if(!equal(a,b))r[3]++;
    }
    return r[3];
}

static void threads(void){
    HANDLE threads[4];DWORD i,id,exitcode;
    for(i=0;i<4;i++){threads[i]=CreateThread(0,0,worker,(void*)i,0,&id);if(!threads[i]){failures++;return;}}
    {DWORD wait,error;SetLastError(0);wait=WaitForMultipleObjects(4,threads,TRUE,300000);error=GetLastError();v66_rows[0][29]=wait;v66_rows[0][30]=error;
    if(wait-WAIT_OBJECT_0>=4){failures++;checkpoint(2);ExitProcess(96);}}
    for(i=0;i<4;i++){v66_rows[2+i][28]=WaitForSingleObject(threads[i],5000);exitcode=0xffffffffu;if(v66_rows[2+i][28]!=WAIT_OBJECT_0||!GetExitCodeThread(threads[i],&exitcode)||exitcode)failures++;v66_rows[2+i][29]=exitcode;CloseHandle(threads[i]);}
}

static void exceptions(void){
    DWORD which,test,a[9],expected[9],old;DWORD*r;
    SetUnhandledExceptionFilter(handler);
    for(test=0;test<3;test++)for(which=0;which<2;which++){
        r=v66_rows[6+test];r[1]=3;call_context(helpers[which],0xffff,0x76543210,expected);
        repair_page=(DWORD)modules[which]+(test==1?0x8000:0x4000);repair_count=debug_count=0;repair_armed=1;debug_armed=test==2;
        if(!VirtualProtect((void*)repair_page,4096,PAGE_NOACCESS,&repair_old)){failures++;r[3]++;continue;}
        call_context(helpers[which],0xffff,0x76543210,a);
        if(!VirtualProtect((void*)repair_page,4096,repair_old,&old))failures++;
        repair_armed=debug_armed=0;r[2]++;r[4+which]=repair_count;r[6+which]=debug_count;
        if(!equal(a,expected)||repair_count!=1||debug_count!=(test==2)){r[3]++;failures++;}
    }
}

static void public_api(void){
    DWORD i,which,mask,results[2],after[2];WORD original_cw;CONTROL functions[2][2];DWORD*r=v66_rows[9];r[1]=4;
    __asm__ volatile("fnstcw %0":"=m"(original_cw));
    for(which=0;which<2;which++){
        functions[which][0]=(CONTROL)GetProcAddress(modules[which],"_controlfp");functions[which][1]=(CONTROL)GetProcAddress(modules[which],"_control87");
        if(!functions[which][0]||!functions[which][1]){r[3]++;failures++;return;}
    }
    for(mask=0;mask<2;mask++)for(i=0;i<4;i++){
        for(which=0;which<2;which++){
            __asm__ volatile("fldcw %0"::"m"(original_cw));
            results[which]=functions[which][mask](i<<8,0x300);after[which]=functions[which][mask](0,0);
        }
        r[2]++;if(results[0]!=results[1]||after[0]!=after[1]){r[3]++;failures++;}
    }
    __asm__ volatile("fldcw %0"::"m"(original_cw));
}

static volatile DWORD sink;
static CONTROL timed_public_api;
static DWORD timed(HELPER function,DWORD n,DWORD*r,DWORD offset){
    LARGE_INTEGER a,b;DWORD i,sum=0;
    if(!QueryPerformanceCounter(&a))failures++;
    for(i=0;i<n;i++)sum+=timed_public_api(0,0);
    if(!QueryPerformanceCounter(&b))failures++;
    sink=sum;r[offset]=a.LowPart;r[offset+1]=a.HighPart;r[offset+2]=b.LowPart;r[offset+3]=b.HighPart;r[offset+4]=sum;
    return b.LowPart-a.LowPart;
}

static BOOL timing_template(DWORD variant){
    const BYTE_SPEC*spec=variant?modified_bytes:original_bytes;DWORD i,old;
    DWORD count=variant?sizeof(modified_bytes)/sizeof(modified_bytes[0]):sizeof(original_bytes)/sizeof(original_bytes[0]);
    BYTE*base=(BYTE*)modules[0];BOOL ok=TRUE;
    if(!VirtualProtect(base+0x4000,4096,PAGE_EXECUTE_READWRITE,&old)||!VirtualProtect(base+0x8000,4096,PAGE_EXECUTE_READWRITE,&old)){failures++;return FALSE;}
    for(i=0;i<count;i++)base[spec[i].rva]=spec[i].value;
    if(!VirtualProtect(base+0x4000,4096,PAGE_EXECUTE_READ,&old)||!VirtualProtect(base+0x8000,4096,PAGE_EXECUTE_READ,&old)||!FlushInstructionCache(GetCurrentProcess(),base,0x9000)){failures++;return FALSE;}
    for(i=0;i<count;i++)if(base[spec[i].rva]!=spec[i].value)ok=FALSE;
    if(!ok)failures++;return ok;
}
static BOOL timing_bytes(DWORD variant){
    const BYTE_SPEC*spec=variant?modified_bytes:original_bytes;DWORD i;
    DWORD count=variant?sizeof(modified_bytes)/sizeof(modified_bytes[0]):sizeof(original_bytes)/sizeof(original_bytes[0]);
    for(i=0;i<count;i++)if(*((BYTE*)modules[0]+spec[i].rva)!=spec[i].value){failures++;return FALSE;}
    return TRUE;
}
static void timing_image_sanity(void){
    DWORD variant,word,a[9],b[9];DWORD*r=v66_rows[11];r[1]=7;
    for(variant=0;variant<2;variant++){
        if(!timing_template(variant))return;
        for(word=0;word<65536;word+=257){
            call_context(helpers[variant],word,0x13579bdf+word,a);
            call_context(helpers[0],word,0x13579bdf+word,b);
            r[2]++;if(!equal(a,b)){r[3]++;failures++;}
        }
    }
    timing_template(0);
}
static void timing(DWORD api){
    timed_public_api=(CONTROL)GetProcAddress(modules[0],api?"_control87":"_controlfp");if(!timed_public_api){failures++;return;}
    static const DWORD sizes[3]={16384,65536,262144};DWORD level,aa,repeat,leg,variant,id=12;LARGE_INTEGER frequency;DWORD*r;
    if(!QueryPerformanceFrequency(&frequency)||!frequency.QuadPart){failures++;return;}
    v66_rows[10][1]=5;v66_rows[10][2]=frequency.LowPart;v66_rows[10][3]=frequency.HighPart;
    DWORD old_class=GetPriorityClass(GetCurrentProcess());int old_priority=GetThreadPriority(GetCurrentThread());
    if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))failures++;
    v66_rows[10][4]=GetPriorityClass(GetCurrentProcess());v66_rows[10][5]=GetThreadPriority(GetCurrentThread());v66_rows[10][6]=(DWORD)timed_public_api;
    timing_template(0); /* Force private writable image pages before pinning. */
    v66_rows[10][7]=VirtualLock((BYTE*)modules[0]+0x4000,4096)&&VirtualLock((BYTE*)modules[0]+0x8000,4096);
    if(!v66_rows[10][7])failures++;timing_image_sanity();
    DWORD expected=((CONTROL)GetProcAddress(modules[1],api?"_control87":"_controlfp"))(0,0);v66_rows[10][11]=expected;
    {WORD cw;__asm__ volatile("fnstcw %0":"=m"(cw));v66_rows[10][12]=cw;v66_rows[10][13]=api;v66_rows[10][14]=1;}

    for(level=0;level<3;level++)for(aa=0;aa<2;aa++)for(repeat=0;repeat<6;repeat++){
        r=v66_rows[id++];r[1]=6;r[2]=sizes[level];r[3]=aa;r[4]=repeat&1;r[5]=0;
        for(leg=0;leg<4;leg++){
            variant=(leg==1||leg==2)^(repeat&1);if(aa)variant=0;
            DWORD warm;
            if(!timing_template(variant))return;
            for(warm=0;warm<1024;warm++)sink=timed_public_api(0,0);
            if(!timing_bytes(variant))return;
            r[6+leg]=timed(helpers[0],sizes[level],r,10+leg*5);
            if(timing_bytes(variant))r[30]|=1u<<(leg+8*variant);
            if(r[14+leg*5]!=expected*sizes[level])failures++;

        }
    }
    timing_template(0);live_bytes(0);
    VirtualUnlock((BYTE*)modules[0]+0x4000,4096);VirtualUnlock((BYTE*)modules[0]+0x8000,4096);
    SetThreadPriority(GetCurrentThread(),old_priority);SetPriorityClass(GetCurrentProcess(),old_class);
}

static BYTE event_buffer[65536];
static void event_records(DWORD *stop,DWORD *boot){
    HANDLE log;DWORD read,needed,offset,passes;EVENTLOGRECORD *record;
    *stop=*boot=0;log=OpenEventLogA(0,"System");if(!log){failures++;return;}
    for(passes=0;passes<8;passes++){
        if(!ReadEventLogA(log,EVENTLOG_SEQUENTIAL_READ|EVENTLOG_BACKWARDS_READ,0,event_buffer,sizeof(event_buffer),&read,&needed))break;
        for(offset=0;offset+sizeof(EVENTLOGRECORD)<=read;offset+=record->Length){
            record=(EVENTLOGRECORD*)(event_buffer+offset);
            if(record->Length<sizeof(EVENTLOGRECORD)||offset+record->Length>read){failures++;break;}
            if((record->EventID&65535)==6006&&record->RecordNumber>*stop)*stop=record->RecordNumber;
            if((record->EventID&65535)==6005&&record->RecordNumber>*boot)*boot=record->RecordNumber;
        }
        if(*stop&&*boot)break;
    }
    CloseEventLog(log);
}

static BOOL shutdown_privilege(void){
    HANDLE token;TOKEN_PRIVILEGES privilege;BOOL ok;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
    privilege.PrivilegeCount=1;
    if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&privilege.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
    privilege.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(NO_ERROR);
    ok=AdjustTokenPrivileges(token,FALSE,&privilege,0,0,0)&&GetLastError()==NO_ERROR;CloseHandle(token);return ok;
}

static DWORD boot_marker[16],boot_second,boot_can_reboot;
static char boot_marker_path[]="?:\\B67M01.BIN";
static void boot_state(char drive){
    HANDLE file;DWORD got,stop,boot;
    boot_marker_path[0]=drive;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
    file=CreateFileA(boot_marker_path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file!=INVALID_HANDLE_VALUE){
        got=0;boot_second=ReadFile(file,boot_marker,sizeof(boot_marker),&got,0)&&got==sizeof(boot_marker)&&boot_marker[0]==0x67c1ea01&&boot_marker[15]==fnv((BYTE*)boot_marker,60);CloseHandle(file);
        if(!boot_second){failures++;checkpoint(3);for(;;)Sleep(1000);}
        v66_phase[13]=boot_marker[1];v66_phase[14]=boot_marker[2];
        /* EventLog startup is checked after the complete second workload. */
    }else{
        if(GetLastError()!=ERROR_FILE_NOT_FOUND){failures++;checkpoint(3);for(;;)Sleep(1000);}
        boot_marker[0]=0x67c1ea01;boot_marker[1]=stop;boot_marker[2]=boot;
    }
}
static BOOL boot_stamp(void){
    DWORD done=0;HANDLE file;BOOL ok;
    boot_marker[15]=fnv((BYTE*)boot_marker,60);
    file=CreateFileA(boot_marker_path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    ok=WriteFile(file,boot_marker,sizeof(boot_marker),&done,0)&&done==sizeof(boot_marker)&&FlushFileBuffers(file);CloseHandle(file);
    return ok&&shutdown_privilege();
}
#include "stability_msvcrt_v66.h"
void WINAPI start(void){
    char windows[260],path[]="?:\\B67ORIG.DLL";DWORD i;FILETIME c,e,k,u;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
    v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows))&&VirtualLock((void*)v67_ready,sizeof(v67_ready));
    {BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]=='.'&&s[j].Name[1]=='r'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;}
    GetWindowsDirectoryA(windows,260);path[0]=windows[0];boot_state(windows[0]);v66_rows[0][1]=0;
    modules[0]=LoadLibraryA(path);
    /* The second explicit path is kept separate from Windows' MSVCRT name. */
    {char second[]="?:\\B67PATCH.DLL";second[0]=windows[0];modules[1]=LoadLibraryA(second);}
    for(i=0;i<2;i++){
        v66_rows[0][2+i]=(DWORD)modules[i];if(!modules[i]){failures++;v66_rows[0][4+i]=GetLastError();checkpoint(2);for(;;)Sleep(1000);}
        helpers[i]=(HELPER)((BYTE*)modules[i]+0x40dc);v66_rows[0][8+i]=live_bytes(i);
    }
    if(modules[0]==modules[1]){failures++;checkpoint(2);for(;;)Sleep(1000);}
    exhaustive();threads();exceptions();public_api();
    for(i=0;i<2;i++)v66_rows[0][10+i]=live_bytes(i);
    checkpoint(2);timing(0);checkpoint(6);timing(1);stability_campaign();
    if(!boot_second){
        boot_can_reboot=boot_stamp();if(!boot_can_reboot)failures++;
        checkpoint(4);
        if(boot_can_reboot&&ExitWindowsEx(EWX_REBOOT,0))ExitProcess(0);
        failures++;v66_phase[9]=GetLastError();
    }
    if(boot_second){
        DWORD stop,boot;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>boot_marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
    }
    checkpoint(3);
    if(shutdown_privilege()&&ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);
    v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
}
