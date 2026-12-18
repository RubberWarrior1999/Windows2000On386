"""Preserve R1, add a genuine clean restart and a second independent execution."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration-r2';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'msvcrt-integration/build.json').read_text())
    source=(R/'guest_msvcrt_integration_v66.c').read_text();assert sha(R/'guest_msvcrt_integration_v66.c')==prior['source_sha256']
    helper=(R/'guest_persistence_integrity_v66.c').read_text();helpers=helper[helper.index('static BYTE event_buffer'):helper.index('void WINAPI start(void)')]
    boot='''static DWORD boot_marker[16],boot_second,boot_can_reboot;
static char boot_marker_path[]="?:\\\\B66MRBT.BIN";
static void boot_state(char drive){
    HANDLE file;DWORD got,stop,boot;
    boot_marker_path[0]=drive;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
    file=CreateFileA(boot_marker_path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file!=INVALID_HANDLE_VALUE){
        got=0;boot_second=ReadFile(file,boot_marker,sizeof(boot_marker),&got,0)&&got==sizeof(boot_marker)&&boot_marker[0]==0x66c1ea02&&boot_marker[15]==fnv((BYTE*)boot_marker,60);CloseHandle(file);
        if(!boot_second){failures++;checkpoint(3);for(;;)Sleep(1000);}
        v66_phase[13]=boot_marker[1];v66_phase[14]=boot_marker[2];
        if(stop>boot_marker[1]&&boot>boot_marker[2])v66_phase[15]=1;else failures++;
    }else{
        if(GetLastError()!=ERROR_FILE_NOT_FOUND){failures++;checkpoint(3);for(;;)Sleep(1000);}
        boot_marker[0]=0x66c1ea02;boot_marker[1]=stop;boot_marker[2]=boot;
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
'''
    anchor='void WINAPI start(void){';assert source.count(anchor)==1;source=source.replace(anchor,helpers+boot+anchor)
    anchor='GetWindowsDirectoryA(windows,260);path[0]=windows[0];';assert source.count(anchor)==1
    source=source.replace(anchor,anchor+'boot_state(windows[0]);')
    anchor='checkpoint(2);timing();checkpoint(3);for(;;)Sleep(1000);';assert source.count(anchor)==1
    source=source.replace(anchor,'''checkpoint(2);timing();
    if(!boot_second){
        boot_can_reboot=boot_stamp();if(!boot_can_reboot)failures++;
        checkpoint(4);
        if(boot_can_reboot&&ExitWindowsEx(EWX_REBOOT,0))ExitProcess(0);
        failures++;v66_phase[9]=GetLastError();
    }
    checkpoint(3);for(;;)Sleep(1000);''')
    c=R/'guest_msvcrt_integration_v66_r2.c';assert not c.exists();c.write_text(source)
    manifest=build(c,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32'])
    cc=Path(manifest['arguments'][0]);result=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000)
    names={line.split()[-1]:int(line.split()[0],16) for line in result.stdout.splitlines() if len(line.split())==3};pe=dependency('pefile').PE(str(out/'probe.exe'))
    from cleanup_media_perf_v62 import KEEP
    from recover_windows_v57x import FAT16
    fs=FAT16(KEEP);imports={}
    try:
        for desc in pe.DIRECTORY_ENTRY_IMPORT:
            module=desc.dll.decode().lower();raw=fs.content('/WINNT.1/SYSTEM32/'+module);exports={x.name.decode() for x in dependency('pefile').PE(data=raw).DIRECTORY_ENTRY_EXPORT.symbols if x.name}
            imports[module]=[i.name.decode() for i in desc.imports];assert set(imports[module])<=exports
    finally:fs.close()
    copied={k:prior[k] for k in ['header_SHA256','fields','extra_files','contract_SHA256','deployment','functional','exceptions','public_API','timing','system_DLLs_modified','production_promoted']}
    manifest.update(copied,imports=imports,phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=pe.get_data(names['_v66_checkpoint_ready']-pe.OPTIONAL_HEADER.ImageBase,32).hex(),
        reboot='First boot phases2,4; normal ExitWindowsEx(EWX_REBOOT,0); second boot phases2,3 with new6006/6005 records',
        initial_source_SHA256=prior['source_sha256'],event_helper_source_SHA256=sha(R/'guest_persistence_integrity_v66.c'))
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_MSVCRT_REBOOT_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
