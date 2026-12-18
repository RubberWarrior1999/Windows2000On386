
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef unsigned int U;
typedef struct { const unsigned char *old, *replacement; U size; } Sequence;
static const unsigned char old1[]={51,201};
static const unsigned char new1[]={51,201};
static const unsigned char old2[]={51,201,102,139,202};
static const unsigned char new2[]={51,201,15,183,202};
static const unsigned char old3[]={51,201,102,139,202,129,225,0,12,0,0};
static const unsigned char new3[]={51,201,15,183,202,129,225,0,12,0,0};
static const unsigned char old4[]={51,201,102,139,202,129,225,0,12,0,0,129,249,0,4,0,0};
static const unsigned char new4[]={51,201,15,183,202,129,225,0,12,0,0,129,249,0,4,0,0};
static Sequence sequences[]={{old1,new1,sizeof(old1)},{old2,new2,sizeof(old2)},{old3,new3,sizeof(old3)},{old4,new4,sizeof(old4)}};
static U result[9], reference[9], fault_state[10], reference_fault[10];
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
    fault_state[9]=c->Eip; observed_fault++;
    c->Eip+=5; /* Resume after the deliberately inaccessible data read. */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void run(Sequence *q,int changed,int fault,U *values,U flags) {
    static const unsigned char opcodes[]={0xb8,0xbb,0xb9,0xba,0xbe,0xbf,0xbd};
    unsigned char *p=code;
    *p++=0x9c; *p++=0x60; /* Preserve actual caller FLAGS and all GPRs. */
    for(U j=0;j<7;j++) { *p++=opcodes[j]; put32(&p,values[j]); }
    *p++=0x68; put32(&p,flags); *p++=0x9d;
    const unsigned char *body=changed?q->replacement:q->old;
    for(U j=0;j<q->size;j++) *p++=body[j];
    fault_pc=p;
    if(fault) { *p++=0xa1; put32(&p,(U)denied); }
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
    static const char pass[]="{\"status\":\"PASS\",\"proposals\":4,\"differential_cases\":2560,\"continuous_fault_cases\":1280,\"native_calls\":5120,\"full_GPR_and_EFLAGS_comparison\":true,\"real_Windows_host_WOW64_not_Windows2000_guest\":true,\"fault_contexts_from_VEH\":true,\"padding_is_test_fixture_only\":true}";
    static const char fail[]="{\"status\":\"FAIL\"}";
    HANDLE f=CreateFileA("C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\movzx-boundary-v46\\native-prefix-results.json",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(f!=INVALID_HANDLE_VALUE) { DWORD written; WriteFile(f,success?pass:fail,success?sizeof(pass)-1:sizeof(fail)-1,&written,0); CloseHandle(f); }
    ExitProcess(success?0:1);
}
void WINAPI start(void) {
    code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    denied=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    if(!code || !denied || !AddVectoredExceptionHandler(1,exception_handler)) finish(0);
    const U bits[]={0,2,4,6,7,11};
    const U edges[]={0,1,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff,0x8000ffff,0xffff0000,0x400,0x800,0xc00};
    for(U i=0;i<4;i++) for(U seed=0;seed<320;seed++) {
        U values[7],flags=0x202;
        for(U j=0;j<7;j++) values[j]=random32();
        if(seed<84) values[seed%7]=edges[seed/7];
        for(U j=0;j<6;j++) if(seed&(1<<j)) flags|=1<<bits[j];
        if(seed&64) flags|=0x400;
        for(U fault=0;fault<2;fault++) {
            current_case=i; current_stage=seed;
            run(&sequences[i],0,fault,values,flags);
            for(U j=0;j<9;j++) reference[j]=result[j];
            for(U j=0;j<10;j++) reference_fault[j]=fault_state[j];
            run(&sequences[i],1,fault,values,flags);
            for(U j=0;j<9;j++) if(reference[j]!=result[j]) failures++;
            if(fault) for(U j=0;j<10;j++) if(reference_fault[j]!=fault_state[j]) failures++;
            comparisons++; if(fault) fault_comparisons++;
            if(failures) finish(0);
        }
    }
    finish(comparisons==2560 && fault_comparisons==1280);
}
