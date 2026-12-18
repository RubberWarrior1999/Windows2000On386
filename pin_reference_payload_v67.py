"""Keep the reference snapshot pages resident; retain the prepared first build."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    folder=OUT/'reference-stress';old=json.loads((folder/'build.json').read_text());(folder/'build-prepared-r1.json').write_text(json.dumps(old,indent=2));text=Path(old['source']).read_text();anchor='void WINAPI start(void){';assert text.count(anchor)==1
    pin='''static void reference_pin(void){
 BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;MEMORYSTATUS ms;SYSTEM_INFO info;
 if(!VirtualLock((void*)v66_phase,sizeof(v66_phase))||!VirtualLock((void*)v67_ready,sizeof(v67_ready))||!VirtualLock(v66_rows,sizeof(v66_rows))||!VirtualLock(v67_stress_rows,sizeof(v67_stress_rows))||!VirtualLock((void*)v67_diagnostic,sizeof(v67_diagnostic)))failures++;
 for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]=='.'&&s[j].Name[1]=='r'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;
 ms.dwLength=sizeof(ms);GlobalMemoryStatus(&ms);v67_diagnostic[3]=ms.dwAvailPhys;GetSystemInfo(&info);v67_diagnostic[62]=info.dwProcessorType;
}
'''
    text=text.replace(anchor,pin+anchor);anchor='GetWindowsDirectoryA(w,260);drive=w[0];';assert text.count(anchor)==1;text=text.replace(anchor,anchor+'reference_pin();');src=R/'guest_reference_stress_v67_r2.c';assert not src.exists();src.write_text(text);compiled=build(src,folder/'probe-pinned.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout;symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};old.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:old[field]=symbols[symbol]
    old.update(source_headers=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['stability_reference_v67.h','reference_threads_v67.h','guest_storage_integrity_v66.c','native_boot_check_v66.h']],snapshot_pages_pinned=True,original_prepared_not_executed=True);(folder/'build.json').write_text(json.dumps(old,indent=2));print('REFERENCE_STRESS_PINNED_BUILD_READY',flush=True)

if __name__=='__main__':main()
