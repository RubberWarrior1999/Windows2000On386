"""Real host 16-bit read faults and FILE_MAP_COPY reads for MOVZX templates."""
import json
import re
import subprocess
from pathlib import Path
import validate_boolean_candidates_v45 as v
O=v.R/'reports/operand-prefix-v48/memory-native'


def main():
    O.mkdir(exist_ok=True);base=Path(v.OUT/'native-windows.c').read_text()
    base,n=re.subn(r'static const unsigned char (?:old|new)\d+\[\]=\{[^}]+\};\n','',base);assert n==14
    arrays='static const unsigned char old1[]={51,201,102,139,10,57,201};\nstatic const unsigned char new1[]={51,201,15,183,10,57,201};\n'
    base=base.replace('static Sequence sequences[]=',arrays+'static Sequence sequences[]=')
    base,n=re.subn(r'static Sequence sequences\[\]=\{[^\n]+;','static Sequence sequences[]={{old1,new1,sizeof(old1)}};',base);assert n==1
    base=base.replace('fault_state[10], reference_fault[10]','fault_state[11], reference_fault[11]')
    base=base.replace('fault_state[9]=c->Eip; observed_fault++;','fault_state[9]=c->Eip; fault_state[10]=(U)e->ExceptionRecord->ExceptionInformation[1]; observed_fault++;')
    base=base.replace('c->Eip+=5;','c->Eip+=3;')
    base=base.replace('const unsigned char *body=changed?q->replacement:q->old;','const unsigned char *body=changed?q->replacement:q->old;\n    fault_pc=p+2;')
    base=base.replace('    fault_pc=p;\n    if(fault) { *p++=0xa1; put32(&p,(U)denied); }','')
    # Values are dereferenced by the tested MOV, not by a synthetic later load.
    assert 'if(fault) { *p++=0xa1' not in base
    log=O/'results.json';oldlog=str(v.OUT/'native-windows-result.json');assert json.dumps(oldlog) in base
    base=base.replace(json.dumps(oldlog),json.dumps(str(log)))
    base=base.replace('\\"proposals\\":7','\\"proposals\\":1').replace('4480','320').replace('2240','128').replace('8960','640')
    backing=O/'cow-backing.bin';backing.write_bytes(bytes([0x34,0x92])+bytes(4094))
    start=base.index('void WINAPI start(void)')
    base=base[:start]+r'''
void WINAPI start(void) {
    code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    unsigned char *rw=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    unsigned char *ro=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    unsigned char *absent=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    unsigned char *split=VirtualAlloc(0,8192,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    DWORD oldprot;MEMORY_BASIC_INFORMATION mbi;
    HANDLE file=CreateFileA(BACKING,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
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
'''
    base=base.replace('BACKING',json.dumps(str(backing)))
    source=O/'memory-tests.c';source.write_text(base);exe=O/'memory-tests.exe'
    args=json.loads((v.OUT/'native-windows-result.json').read_text())['compiler_command'];args[args.index('-o')+1]=str(exe);args[-2]=str(source)
    build=subprocess.run(args,capture_output=True,text=True,timeout=60,creationflags=0x08000000);assert build.returncode==0,build.stderr
    run=subprocess.run([str(exe)],timeout=60,creationflags=0x08000000);assert run.returncode==0,(run.returncode,log.read_text() if log.exists() else 'no log')
    r=json.loads(log.read_text());assert r['status']=='PASS'
    assert backing.read_bytes()==bytes([0x34,0x92])+bytes(4094)
    r.update(source_sha256=v.sha_file(source),exe_sha256=v.sha_file(exe),backing_sha256=v.sha_file(backing),
             modes=['read-write source','read-only source','real FILE_MAP_COPY read','inaccessible source','two-byte read crossing into inaccessible second page'],
             full_EFLAGS_GPR_fault_PC_and_fault_address_compared=True,read_width_bits=16,
             no_source_writes=True,backing_file_unchanged=True,writecopy_protection_preserved=True,
             data_fault_handler_skips_faulting_read_for_test_completion=True,
             transparent_data_fault_repair_not_tested=True,DRx_watchpoint_not_tested=True,
             exact_production_sites_not_approved_by_template=True,performance_claim=False,
             padding_used=False)
    r.pop('padding_is_test_fixture_only',None)
    v.dump(log,r);print('MEMORY HOST PASS 320 comparisons / 128 fault contexts / COW backing unchanged',flush=True)


if __name__=='__main__':main()
