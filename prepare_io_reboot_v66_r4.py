"""R3 plus ordered restart events and a final native clean shutdown."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'io-persistence-r4';out.mkdir(exist_ok=False)
    old=OUT/'io-persistence-r3';prior=json.loads((old/'build.json').read_text());source=R/'guest_io_persistence_v66_r3.c';assert sha(source)==prior['source_sha256']
    text=source.read_text();anchor='if(previous){if(stop>marker[1]&&boot>marker[2])v66_phase[15]=1;else failures++;}'
    assert text.count(anchor)==1;text=text.replace(anchor,'/* Check ordered events after the second workload, allowing EventLog startup to finish. */')
    anchor='if(previous){checkpoint(3);for(;;)Sleep(1000);}';assert text.count(anchor)==1
    text=text.replace(anchor,'''if(previous){
        event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
        checkpoint(3);
        if(shutdown_privilege()&&ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);
        v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
    }''')
    source=R/'guest_io_persistence_v66_r4.c';assert not source.exists();source.write_text(text)
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32']);cc=Path(result['arguments'][0])
    syms=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in syms.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    for key in ['fields','included_source_SHA256','header_SHA256','reference_write_workload','first_boot','second_boot','checkpoint_sleep_guest_ms','system_DLLs_modified','production_promoted']:result[key]=prior[key]
    result.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),
        final_native_shutdown_required=True,ordered_events='Latest6005>latest6006>baseline6006 on second boot; final6006 after that6005',
        source_predecessor_SHA256=prior['source_sha256'])
    from cleanup_media_perf_v62 import KEEP
    from recover_windows_v57x import FAT16
    fs=FAT16(KEEP);imports={}
    try:
        for d in p.DIRECTORY_ENTRY_IMPORT:
            name=d.dll.decode();exports={e.name.decode() for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+name)).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
            imports[name]=[i.name.decode() for i in d.imports];assert set(imports[name])<=exports
    finally:fs.close()
    result['imports']=imports;(out/'build.json').write_text(json.dumps(result,indent=2));print('V66_DURABILITY_AND_CLEAN_SHUTDOWN_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
