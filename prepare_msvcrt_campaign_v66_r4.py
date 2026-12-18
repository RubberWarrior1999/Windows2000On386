"""Same-image timing plus actual x87, GDI, memory, child and clean shutdown."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration-r4';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'msvcrt-integration-r3/build.json').read_text());source=R/'guest_msvcrt_integration_v66_r3.c';assert sha(source)==prior['source_sha256']
    text=source.read_text();anchor='void WINAPI start(void){';assert text.count(anchor)==1;text=text.replace(anchor,'#include "stability_msvcrt_v66.h"\n'+anchor)
    anchor='if(stop>boot_marker[1]&&boot>boot_marker[2])v66_phase[15]=1;else failures++;';assert text.count(anchor)==1
    text=text.replace(anchor,'/* EventLog startup is checked after the complete second workload. */')
    anchor='checkpoint(2);timing();';assert text.count(anchor)==1;text=text.replace(anchor,anchor+'stability_campaign();')
    anchor='checkpoint(3);for(;;)Sleep(1000);\n}';assert text.count(anchor)==1
    text=text.replace(anchor,'''if(boot_second){
        DWORD stop,boot;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>boot_marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
    }
    checkpoint(3);
    if(shutdown_privilege()&&ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);
    v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
}''')
    c=R/'guest_msvcrt_integration_v66_r4.c';assert not c.exists();c.write_text(text)
    result=build(c,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(result['arguments'][0])
    raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in raw.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    from cleanup_media_perf_v62 import KEEP
    from recover_windows_v57x import FAT16
    fs=FAT16(KEEP);imports={}
    try:
        for d in p.DIRECTORY_ENTRY_IMPORT:
            name=d.dll.decode();exports={e.name.decode() for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+name)).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
            imports[name]=[i.name.decode() for i in d.imports];assert set(imports[name])<=exports
    finally:fs.close()
    keys=['header_SHA256','fields','extra_files','contract_SHA256','deployment','functional','exceptions','public_API','system_DLLs_modified','production_promoted','reboot','timing','timing_source_image','measurement_kind','priority','checkpoint_sleep_guest_ms']
    result.update({k:prior[k] for k in keys});result.update(imports=imports,phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),final_native_shutdown_required=True,
        stability_header_SHA256=sha(R/'stability_msvcrt_v66.h'),stability='60guest seconds each boot: x87FISTP rounding under both public APIs,1MiB full memory patterns per round, actual desktop GDI readback, event handles; hidden CMD child with exact file check',
        ordered_restart_events=True,source_predecessor_SHA256=prior['source_sha256'])
    (out/'build.json').write_text(json.dumps(result,indent=2));print('V66_MSVCRT_FULL_CAMPAIGN_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
