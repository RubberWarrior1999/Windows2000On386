/* Real host Windows/WOW64 page faults. Not a Windows 2000 or 386 timing test.
   No visible windows. Every allocation, mapping and protection is this process's. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
DWORD savedEsp,resumeEip,oldBase,oldLimit,functionPtr,returnValue,returnFlags,returnEdx;
DWORD customBase,customLimit,customS,argPage,turnArgOff,retryFault,phase,events,failures;
volatile LONG *target;
CONTEXT frames[4];DWORD accessKinds[4],accessAddresses[4],exceptionCodes[4];
HANDLE output;
static const DWORD INITIAL=0x11223344,DESIRED=0x55667788,SENTINEL=0xdeadc0de;

static void text(const char*s){DWORD n=0,w;while(s[n])++n;WriteFile(output,s,n,&w,0);FlushFileBuffers(output);}
static void num(DWORD n){char b[16];int i=0;do{b[i++]=(char)('0'+n%10);n/=10;}while(n);while(i--){char c[2]={b[i],0};text(c);}}
static void hex(DWORD n){const char*h="0123456789abcdef";int i;for(i=28;i>=0;i-=4){char c[2]={h[(n>>i)&15],0};text(c);}}
static void check(int yes,const char*why){if(!yes){text("FAIL ");text(why);text("\r\n");++failures;}}
__attribute__((naked)) LONG invoke(void*fn,volatile LONG*p,LONG v,DWORD alternateS){
    __asm__ __volatile__(
        "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
        "movl %esp,_savedEsp\nmovl $1f,_resumeEip\n"
        "movl %fs:4,%eax\nmovl %eax,_oldBase\nmovl %fs:8,%eax\nmovl %eax,_oldLimit\n"
        "movl 8(%ebp),%eax\nmovl %eax,_functionPtr\nmovl 12(%ebp),%ecx\nmovl 16(%ebp),%edx\n"
        "movl 20(%ebp),%eax\ntestl %eax,%eax\njz 2f\n"
        "movl %ecx,4(%eax)\nmovl %edx,8(%eax)\naddl $4,%eax\nmovl %eax,%esp\n"
        "movl _customBase,%eax\nmovl %eax,%fs:4\nmovl _customLimit,%eax\nmovl %eax,%fs:8\njmp 3f\n"
        "2: pushl %edx\npushl %ecx\n3: movl $0xa1a1a1a1,%eax\nmovl $0xc1c1c1c1,%ecx\nmovl $0xd1d1d1d1,%edx\n"
        "movl $0xb1b1b1b1,%ebx\nmovl $0x51515151,%esi\nmovl $0x71717171,%edi\nmovl $0x81818181,%ebp\n"
        "pushl $0x202\npopfl\ncall *_functionPtr\nmovl %eax,_returnValue\nmovl %edx,_returnEdx\nmovl _savedEsp,%esp\npushfl\npopl _returnFlags\n"
        "1: movl _savedEsp,%esp\nmovl _oldBase,%eax\nmovl %eax,%fs:4\nmovl _oldLimit,%eax\nmovl %eax,%fs:8\n"
        "popl %edi\npopl %esi\npopl %ebx\npopl %ebp\nmovl _returnValue,%eax\nret\n");
}

LONG CALLBACK handler(EXCEPTION_POINTERS*e){
    DWORD index=events<4?events:3,old;BYTE*page;
    if(e->ExceptionRecord->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION && e->ExceptionRecord->ExceptionCode!=0x80000001){text("FAIL UNEXPECTED EXCEPTION ");hex(e->ExceptionRecord->ExceptionCode);ExitProcess(90);}
    frames[index]=*e->ContextRecord;accessKinds[index]=(DWORD)e->ExceptionRecord->ExceptionInformation[0];accessAddresses[index]=(DWORD)e->ExceptionRecord->ExceptionInformation[1];exceptionCodes[index]=e->ExceptionRecord->ExceptionCode;++events;
    if(retryFault && phase==0){
        page=(BYTE*)(accessAddresses[index]&~4095UL);
        if(accessAddresses[index]>=argPage && argPage && accessAddresses[index]<argPage+4096)goto escape;
        /* Commit if absent, then grant write and initialize only absent memory. */
        {MEMORY_BASIC_INFORMATION mbi;VirtualQuery(page,&mbi,sizeof(mbi));
            if(mbi.State!=MEM_COMMIT){VirtualAlloc(page,4096,MEM_COMMIT,PAGE_READWRITE);*target=(LONG)INITIAL;}
            else VirtualProtect(page,4096,PAGE_READWRITE,&old);}
        if(turnArgOff){VirtualProtect((void*)argPage,4096,PAGE_NOACCESS,&old);phase=1;}
        else phase=2;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
escape:
    e->ContextRecord->Eip=resumeEip;e->ContextRecord->Esp=savedEsp;return EXCEPTION_CONTINUE_EXECUTION;
}

static void reset(void){DWORD i;events=0;phase=0;retryFault=0;turnArgOff=0;argPage=0;returnValue=SENTINEL;returnFlags=0;returnEdx=0;for(i=0;i<4;++i){accessKinds[i]=0;accessAddresses[i]=0;exceptionCodes[i]=0;}}
static void record(const char*name,int up,const char*scenario){DWORD i;text("CASE ");text(name);text(up?" UP ":" MP ");text(scenario);text(" EVENTS=");num(events);text(" RETURN=");hex(returnValue);text(" EDX_RETURN=");hex(returnEdx);text(" FLAGS=");hex(returnFlags);text("\r\n");for(i=0;i<events&&i<4;++i){CONTEXT*c=&frames[i];text("FAULT PC_OFFSET=");num(c->Eip-functionPtr);text(" CODE=");hex(exceptionCodes[i]);text(" ACCESS=");num(accessKinds[i]);text(" EAX=");hex(c->Eax);text(" EDX=");hex(c->Edx);text(" ECX=");hex(c->Ecx);text(" EBX=");hex(c->Ebx);text(" ESI=");hex(c->Esi);text(" EDI=");hex(c->Edi);text(" EBP=");hex(c->Ebp);text(" ESP=");hex(c->Esp);text(" EFLAGS=");hex(c->EFlags);text(" DS=");hex(c->SegDs);text(" SS=");hex(c->SegSs);text("\r\n");}}

void WINAPI start(void){
    BYTE*code,*region,*custom;DWORD old,up,which,scenario,offset,retry,i;HANDLE backing,mapping;BYTE*shared,*private;
    BYTE original[]={0x8b,0x4c,0x24,4,0x8b,0x54,0x24,8,0x8b,1,0xf0,0x0f,0xb1,0x11,0x75,0xfa,0xc2,8,0};
    BYTE eaxbody[]={0x8b,0x4c,0x24,4,0x8b,0x54,0x24,8,0x89,0xd0,0xf0,0x87,0x41,0,0x39,0xc0,0xc2,8,0};
    BYTE edxbody[]={0x8b,0x4c,0x24,4,0x8b,0x54,0x24,8,0x8b,1,0xf0,0x87,0x51,0,0x89,0xd0,0x8b,0x54,0x24,8,0x39,0xc0,0xc2,8,0};
    const char*names[]={"ORIGINAL","XCHG_EAX","XCHG_EDX_RELOAD"};
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    output=CreateFileA("C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\exchange-v44\\native-pages-90.txt",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(output==INVALID_HANDLE_VALUE)ExitProcess(1);
    text("REAL HOST WINDOWS WOW64 PAGE TEST; NOT WINDOWS 2000 GUEST; NO PERFORMANCE CLAIM\r\n");
    check(AddVectoredExceptionHandler(1,handler)!=0,"VEH");code=(BYTE*)VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);check(code!=0,"CODE ALLOCATION");
    for(up=0;up<2;++up){
        original[10]=eaxbody[10]=edxbody[10]=up?0x90:0xf0;VirtualProtect(code,4096,PAGE_READWRITE,&old);
        for(i=0;i<sizeof(original);++i)code[i]=original[i];for(i=0;i<sizeof(eaxbody);++i)code[128+i]=eaxbody[i];for(i=0;i<sizeof(edxbody);++i)code[256+i]=edxbody[i];VirtualProtect(code,4096,PAGE_EXECUTE_READ,&old);FlushInstructionCache(GetCurrentProcess(),code,4096);
        for(which=0;which<3;++which){
            for(scenario=0;scenario<3;++scenario)for(offset=0;offset<2;++offset)for(retry=0;retry<2;++retry){
                reset();retryFault=retry;region=(BYTE*)VirtualAlloc(0,8192,MEM_RESERVE|(scenario==2?0:MEM_COMMIT),scenario==2?PAGE_NOACCESS:PAGE_READWRITE);check(region!=0,"TARGET ALLOCATION");
                target=(volatile LONG*)(region+(offset?4095:128));if(scenario!=2)*target=(LONG)INITIAL;
                if(scenario==1)VirtualProtect(region+(offset?4096:0),4096,PAGE_READONLY,&old);
                if(scenario==2 && offset){/* Commit second page only during retry; first read is absent as well. */VirtualAlloc(region,4096,MEM_COMMIT,PAGE_READWRITE);region[4095]=0x44;}
                invoke(code+which*128,target,(LONG)DESIRED,0);record(names[which],up,scenario==0?"RW":scenario==1?(retry?"RO_RETRY":"RO_FAULT"):(retry?"ABSENT_RETRY":"ABSENT_FAULT"));
                if(scenario==0||retry){check(returnValue==INITIAL,"RETURN OLD VALUE");check((DWORD)*target==DESIRED,"WRITE RESULT");}
                else check(events==1 && returnValue==SENTINEL,"PRECISE FAULT CAUGHT");
                if(scenario==1 && !retry){VirtualProtect(region,8192,PAGE_READWRITE,&old);check((DWORD)*target==INITIAL,"FAULT MUST NOT PARTIALLY WRITE");}
                VirtualFree(region,0,MEM_RELEASE);
            }
            /* True OS COW: copy view changes, shared view/backing remains old. */
            backing=CreateFileA("C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\exchange-v44\\cow-backing-v2.bin",GENERIC_READ|GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_TEMPORARY,0);check(backing!=INVALID_HANDLE_VALUE,"COW FILE");SetFilePointer(backing,8192,0,FILE_BEGIN);SetEndOfFile(backing);
            mapping=CreateFileMappingA(backing,0,PAGE_READWRITE,0,8192,0);shared=(BYTE*)MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,8192);*(DWORD*)(shared+128)=INITIAL;FlushViewOfFile(shared,8192);
            private=(BYTE*)MapViewOfFile(mapping,FILE_MAP_COPY,0,0,8192);reset();target=(volatile LONG*)(private+128);invoke(code+which*128,target,(LONG)DESIRED,0);record(names[which],up,"TRUE_OS_COW");
            check(returnValue==INITIAL && (DWORD)*target==DESIRED && *(DWORD*)(shared+128)==INITIAL && events==0,"OS COW PRIVATE/SHARED STATE");UnmapViewOfFile(private);UnmapViewOfFile(shared);CloseHandle(mapping);CloseHandle(backing);
            /* Remove the second argument page from a legitimate target-write
               fault handler, before the atomic instruction is retried. */
            reset();custom=(BYTE*)VirtualAlloc(0,16384,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);customBase=(DWORD)custom+16384;customLimit=(DWORD)custom;customS=(DWORD)custom+12288-8;argPage=(DWORD)custom+12288;
            region=(BYTE*)VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);target=(volatile LONG*)(region+128);*target=(LONG)INITIAL;VirtualProtect(region,4096,PAGE_READONLY,&old);retryFault=1;turnArgOff=1;
            invoke(code+which*128,target,(LONG)DESIRED,customS);record(names[which],up,"ARGUMENT_PAGE_REMOVED_DURING_WRITE_FAULT_RETRY");
            if(which==2)check(events==2 && returnValue==SENTINEL && (DWORD)*target==DESIRED,"POST-ATOMIC ARGUMENT READ COUNTEREXAMPLE");
            else check(events==1 && returnValue==INITIAL && (DWORD)*target==DESIRED,"ORIGINAL HAS NO POST-ATOMIC ARGUMENT READ");
            VirtualFree(region,0,MEM_RELEASE);VirtualFree(custom,0,MEM_RELEASE);
            reset();custom=(BYTE*)VirtualAlloc(0,16384,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);customBase=(DWORD)custom+16384;customLimit=(DWORD)custom;customS=(DWORD)custom+12288-8;
            target=(volatile LONG*)(customS+6);
            {DWORD aliasOld=((DESIRED&0xffff)<<16)|((DWORD)target>>16);
             invoke(code+which*128,target,(LONG)DESIRED,customS);record(names[which],up,"POINTEE_OVERLAPS_ARGUMENT_NO_CONCURRENCY");
             check(events==0 && returnValue==aliasOld && (DWORD)*target==DESIRED,"OVERLAP OLD VALUE AND WRITE");
             if(which==2)check(returnEdx!=DESIRED,"ARGUMENT REREAD CHANGES FINAL EDX");else check(returnEdx==DESIRED,"ORIGINAL FINAL EDX PRESERVED");}
            VirtualFree(custom,0,MEM_RELEASE);

        }
    }
    text("END FAILURES=");num(failures);text("\r\n");CloseHandle(output);ExitProcess(failures?2:0);
}
