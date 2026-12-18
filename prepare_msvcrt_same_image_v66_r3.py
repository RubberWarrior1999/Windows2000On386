"""Time A/B in the SAME loaded private DLL pages, pinned after initial COW."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration-r3';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'msvcrt-integration-r2/build.json').read_text());c0=R/'guest_msvcrt_integration_v66_r2.c';assert sha(c0)==prior['source_sha256']
    source=c0.read_text();anchor='static void timing(void){';assert source.count(anchor)==1
    additional='''static BOOL timing_template(DWORD variant){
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
'''
    source=source.replace(anchor,additional+anchor)
    source=source.replace('static const DWORD sizes[3]={64,256,1024};','static const DWORD sizes[3]={16384,65536,262144};')
    anchor='v66_rows[10][1]=5;v66_rows[10][2]=frequency.LowPart;v66_rows[10][3]=frequency.HighPart;';assert source.count(anchor)==1
    source=source.replace(anchor,anchor+'''
    DWORD old_class=GetPriorityClass(GetCurrentProcess());int old_priority=GetThreadPriority(GetCurrentThread());
    if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))failures++;
    v66_rows[10][4]=GetPriorityClass(GetCurrentProcess());v66_rows[10][5]=GetThreadPriority(GetCurrentThread());v66_rows[10][6]=(DWORD)helpers[0];
    timing_template(0); /* Force private writable image pages before pinning. */
    v66_rows[10][7]=VirtualLock((BYTE*)modules[0]+0x4000,4096)&&VirtualLock((BYTE*)modules[0]+0x8000,4096);
    if(!v66_rows[10][7])failures++;timing_image_sanity();
    DWORD expected=helpers[1](0xffff);v66_rows[10][11]=expected;
''')
    anchor='r[6+leg]=timed(helpers[variant],sizes[level],r,10+leg*5);';assert source.count(anchor)==1
    source=source.replace(anchor,'''DWORD warm;
            if(!timing_template(variant))return;
            for(warm=0;warm<1024;warm++)sink=helpers[0](0xffff);
            if(!timing_bytes(variant))return;
            r[6+leg]=timed(helpers[0],sizes[level],r,10+leg*5);
            if(timing_bytes(variant))r[30]|=1u<<(leg+8*variant);
            if(r[14+leg*5]!=expected*sizes[level])failures++;
''')
    anchor='\n}\n\nstatic BYTE event_buffer';assert source.count(anchor)==1
    source=source.replace(anchor,'''
    timing_template(0);live_bytes(0);
    VirtualUnlock((BYTE*)modules[0]+0x4000,4096);VirtualUnlock((BYTE*)modules[0]+0x8000,4096);
    SetThreadPriority(GetCurrentThread(),old_priority);SetPriorityClass(GetCurrentProcess(),old_class);
}\n\nstatic BYTE event_buffer''')
    # Shorter published-checkpoint waits; host captures already suspend the VM.
    source=source.replace('Sleep(90000);','Sleep(15000);')
    c=R/'guest_msvcrt_integration_v66_r3.c';assert not c.exists();c.write_text(source)
    manifest=build(c,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32'])
    cc=Path(manifest['arguments'][0]);text=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in text.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    keep=['header_SHA256','fields','extra_files','contract_SHA256','deployment','functional','exceptions','public_API','system_DLLs_modified','production_promoted','reboot']
    manifest.update({k:prior[k] for k in keep});manifest.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),
        timing='36 paired rows;16384/65536/262144 calls;3ABBA+3BAAB and6A/A per load; same compiled caller, same actual loaded private DLL pages, initial COW then VirtualLock,1024 warmup calls each leg',
        timing_source_image='Both byte templates applied in original private LoadLibrary mapping at identical helper VA, then restored to original; no anonymous code copy',
        measurement_kind='Elapsed QPC, not exclusive CPU cycles',priority='Guest high process/highest thread only during timing, then restore',
        imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in p.DIRECTORY_ENTRY_IMPORT},checkpoint_sleep_guest_ms=15000,
        predecessor_source_SHA256=prior['source_sha256'])
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_MSVCRT_SAME_IMAGE_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
