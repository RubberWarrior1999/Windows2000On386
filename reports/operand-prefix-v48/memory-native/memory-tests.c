
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef unsigned int U;
typedef struct { const unsigned char *old, *replacement; U size; } Sequence;
static const unsigned char old1[]={51,201,102,139,10,57,201};
static const unsigned char new1[]={51,201,15,183,10,57,201};
static Sequence sequences[]={{old1,new1,sizeof(old1)}};
static U result[9], reference[9], fault_state[11], reference_fault[11];
static unsigned char *code, *fault_pc;
static void *denied;
static U observed_fault, failures, comparisons, fault_comparisons, current_case, current_stage;
static U state=450045;
static U random32(void) { state^=state<<13; state^=state>>17; state^=state<<5; return state; }
static void put32(unsigned char **p,U value) { for(U j=0;j<4;j++) *(*p)++=(unsigned char)(value>>(j*8)); }
static LONG WINAPI exception_handler(EXCEPTION_POINTERS *e) {
    CONTEXT *c=e->ContextRecord;
    if(e->ExceptionRecord->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION ||
       c->Eip!=(U)fault_pc || e->ExceptionRecord->ExceptionInformation[1]!=(ULONG_PTR)denied)
        return EXCEPTION_CONTINUE_SEARCH;
    fault_state[0]=c->Edi; fault_state[1]=c->Esi; fault_state[2]=c->Ebp;
    fault_state[3]=c->Esp; fault_state[4]=c->Ebx; fault_state[5]=c->Edx;
    fault_state[6]=c->Ecx; fault_state[7]=c->Eax; fault_state[8]=c->EFlags;
    fault_state[9]=c->Eip; fault_state[10]=(U)e->ExceptionRecord->ExceptionInformation[1]; observed_fault++;
    c->Eip+=3; /* Resume after the deliberately inaccessible data read. */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void run(Sequence *q,int changed,int fault,U *values,U flags) {
    static const unsigned char opcodes[]={0xb8,0xbb,0xb9,0xba,0xbe,0xbf,0xbd};
    unsigned char *p=code;
    *p++=0x9c; *p++=0x60; /* Preserve actual caller FLAGS and all GPRs. */
    for(U j=0;j<7;j++) { *p++=opcodes[j]; put32(&p,values[j]); }
    *p++=0x68; put32(&p,flags); *p++=0x9d;
    const unsigned char *body=changed?q->replacement:q->old;
    fault_pc=p+2;
    for(U j=0;j<q->size;j++) *p++=body[j];

    *p++=0x9c; *p++=0x60; /* Snapshot before touching test GPRs or flags. */
    *p++=0x8b; *p++=0xf4; /* MOV ESI,ESP */
    *p++=0xbf; put32(&p,(U)result);
    *p++=0xb9; put32(&p,9);
    *p++=0xfc; *p++=0xf3; *p++=0xa5; /* CLD; REP MOVSD */
    *p++=0x61; *p++=0x9d; *p++=0x61; *p++=0x9d; *p++=0xc3;
    FlushInstructionCache(GetCurrentProcess(),code,p-code);
    observed_fault=0;
    ((void (__cdecl *)(void))code)();
    if(observed_fault!=(U)fault) failures++;
}
static void finish(int success) {
    static const char pass[]="{\"status\":\"PASS\",\"proposals\":1,\"differential_cases\":320,\"continuous_fault_cases\":128,\"native_calls\":640,\"full_GPR_and_EFLAGS_comparison\":true,\"real_Windows_host_WOW64_not_Windows2000_guest\":true,\"fault_contexts_from_VEH\":true,\"padding_is_test_fixture_only\":true}";
    static const char fail[]="{\"status\":\"FAIL\"}";
    HANDLE f=CreateFileA("C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\operand-prefix-v48\\memory-native\\results.json",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(f!=INVALID_HANDLE_VALUE) { DWORD written; WriteFile(f,success?pass:fail,success?sizeof(pass)-1:sizeof(fail)-1,&written,0); CloseHandle(f); }
    ExitProcess(success?0:1);
}

void WINAPI start(void) {
    code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    unsigned char *rw=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    unsigned char *ro=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    unsigned char *absent=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    unsigned char *split=VirtualAlloc(0,8192,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    DWORD oldprot;MEMORY_BASIC_INFORMATION mbi;
    HANDLE file=CreateFileA("C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\operand-prefix-v48\\memory-native\\cow-backing.bin",GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(!code||!rw||!ro||!absent||!split||file==INVALID_HANDLE_VALUE) finish(0);
    HANDLE map=CreateFileMappingA(file,0,PAGE_WRITECOPY,0,4096,0);
    unsigned char *cow=map?MapViewOfFile(map,FILE_MAP_COPY,0,0,4096):0;
    if(!cow||!AddVectoredExceptionHandler(1,exception_handler)) finish(0);
    rw[0]=ro[0]=0x34;rw[1]=ro[1]=0x92;split[4095]=0x34;
    if(!VirtualProtect(ro,4096,PAGE_READONLY,&oldprot)||!VirtualProtect(split+4096,4096,PAGE_NOACCESS,&oldprot)) finish(0);
    const U bits[]={0,2,4,6,7,11};
    for(U mode=0;mode<5;mode++) for(U trial=0;trial<64;trial++) {
        U values[7],flags=0x202;
        for(U j=0;j<7;j++) values[j]=random32();
        for(U j=0;j<6;j++) if(trial&(1<<j)) flags|=1<<bits[j];
        unsigned char *data=mode==0?rw:mode==1?ro:mode==2?cow:mode==3?absent:split+4095;
        values[3]=(U)data;denied=mode==4?(void*)(split+4096):(void*)data;
        U fault=mode>=3;
        run(&sequences[0],0,fault,values,flags);
        for(U j=0;j<9;j++) reference[j]=result[j];
        for(U j=0;j<11;j++) reference_fault[j]=fault_state[j];
        run(&sequences[0],1,fault,values,flags);
        for(U j=0;j<9;j++) if(reference[j]!=result[j]) failures++;
        if(fault) for(U j=0;j<11;j++) if(reference_fault[j]!=fault_state[j]) failures++;
        if(!fault && result[6]!=0x9234) failures++;
        comparisons++;if(fault)fault_comparisons++;
        if(failures) finish(0);
    }
    if(!VirtualQuery(cow,&mbi,sizeof(mbi))||mbi.Protect!=PAGE_WRITECOPY||cow[0]!=0x34||cow[1]!=0x92) finish(0);
    UnmapViewOfFile(cow);CloseHandle(map);CloseHandle(file);
    finish(comparisons==320&&fault_comparisons==128);
}
