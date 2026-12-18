"""Real host x86 execution and continuous access-violation contexts, no guest writes."""
import json
import subprocess
import validate_boolean_candidates_v45 as v


def main():
    out = v.OUT
    out.mkdir(exist_ok=True)
    rows = v.candidates()
    arrays = []
    descriptors = []
    for c in rows:
        guard = b''.join(bytes.fromhex(x['bytes']) for x in c['flag_proof']['instructions'])
        old = bytes.fromhex(c['old_bytes'])
        new = bytes.fromhex(c['new_bytes'])
        for label, raw in [('old', old+guard), ('new', new+b'\x90'*(len(old)-len(new))+guard)]:
            arrays.append('static const unsigned char %s%d[]={%s};' % (
                label, c['id'], ','.join(str(b) for b in raw)))
        descriptors.append('{old%d,new%d,sizeof(old%d)}' % (c['id'], c['id'], c['id']))
    log = out / 'native-windows-result.json'
    source = r'''
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef unsigned int U;
typedef struct { const unsigned char *old, *replacement; U size; } Sequence;
ARRAYS
static Sequence sequences[]={DESCRIPTORS};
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
    static const char pass[]="{\"status\":\"PASS\",\"proposals\":7,\"differential_cases\":4480,\"continuous_fault_cases\":2240,\"native_calls\":8960,\"full_GPR_and_EFLAGS_comparison\":true,\"real_Windows_host_WOW64_not_Windows2000_guest\":true,\"fault_contexts_from_VEH\":true,\"padding_is_test_fixture_only\":true}";
    static const char fail[]="{\"status\":\"FAIL\"}";
    HANDLE f=CreateFileA(LOGPATH,GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(f!=INVALID_HANDLE_VALUE) { DWORD written; WriteFile(f,success?pass:fail,success?sizeof(pass)-1:sizeof(fail)-1,&written,0); CloseHandle(f); }
    ExitProcess(success?0:1);
}
void WINAPI start(void) {
    code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    denied=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    if(!code || !denied || !AddVectoredExceptionHandler(1,exception_handler)) finish(0);
    const U bits[]={0,2,4,6,7,11};
    const U edges[]={0,1,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff,0x8000ffff,0xffff0000,0x400,0x800,0xc00};
    for(U i=0;i<7;i++) for(U seed=0;seed<320;seed++) {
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
    finish(comparisons==4480 && fault_comparisons==2240);
}
'''
    source = source.replace('ARRAYS', '\n'.join(arrays)).replace('DESCRIPTORS', ','.join(descriptors))
    source = source.replace('LOGPATH', json.dumps(str(log)))
    path = out / 'native-windows.c'
    path.write_text(source, encoding='utf-8')
    exe = out / 'native-windows.exe'
    compiler = v.R.parent / 'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args = [str(compiler), '-march=i386', '-mno-sse', '-mno-mmx', '-O2', '-fno-builtin',
            '-fno-stack-protector', '-nostdlib', '-Wl,--subsystem,windows', '-Wl,--entry,_start@0',
            '-o', str(exe), str(path), '-lkernel32']
    compiled = subprocess.run(args, capture_output=True, text=True, timeout=60, creationflags=0x08000000)
    assert compiled.returncode == 0, compiled.stderr
    run = subprocess.run([str(exe)], capture_output=True, timeout=60, creationflags=0x08000000)
    assert run.returncode == 0, (run.returncode, log.read_text() if log.exists() else 'no native log')
    evidence = json.loads(log.read_text())
    assert evidence['status'] == 'PASS'
    evidence.update(source=str(path), source_sha256=v.sha_file(path), exe_sha256=v.sha_file(exe),
                    compiler_command=args, visible_windows=False, performance_claim=False,
                    no_guest_or_ISO_mutation=True)
    v.dump(log, evidence)
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    main()
