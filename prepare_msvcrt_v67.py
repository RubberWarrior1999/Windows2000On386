"""Both public x87 APIs, same-image timing and explicit checkpoint handshake."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

def main():
    out=OUT/'msvcrt';out.mkdir(exist_ok=False)
    prior=json.loads((R/'reports/performance-v66/msvcrt-integration-r6/build.json').read_text());source=Path(prior['source']);assert sha(source)==prior['source_sha256']
    text=source.read_text();changes={
        'volatile DWORD v66_phase[16];':'volatile DWORD v66_phase[16];\nvolatile DWORD v67_ready[4];',
        '    Sleep(15000);':'    v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;\n    Sleep(45000);v67_ready[3]=0;',
        'static void timing(void){\n    timed_public_api=(CONTROL)GetProcAddress(modules[0],"_controlfp");':'static void timing(DWORD api){\n    timed_public_api=(CONTROL)GetProcAddress(modules[0],api?"_control87":"_controlfp");',
        'DWORD expected=((CONTROL)GetProcAddress(modules[1],"_controlfp"))(0,0);':'DWORD expected=((CONTROL)GetProcAddress(modules[1],api?"_control87":"_controlfp"))(0,0);',
        'v66_rows[10][12]=cw;}':'v66_rows[10][12]=cw;v66_rows[10][13]=api;v66_rows[10][14]=1;}',
        'checkpoint(2);timing();stability_campaign();':'checkpoint(2);timing(0);checkpoint(6);timing(1);stability_campaign();',
        'v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows));':'v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows))&&VirtualLock((void*)v67_ready,sizeof(v67_ready));\n    {BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]==\'.\'&&s[j].Name[1]==\'r\'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;}',
    }
    for old,new in changes.items():assert text.count(old)==1,(old,text.count(old));text=text.replace(old,new)
    text=text.replace('B66ORIG.DLL','B67ORIG.DLL').replace('B66PATCH.DLL','B67PATCH.DLL').replace('B66M5BT.BIN','B67M01.BIN').replace('0x66c1ea07','0x67c1ea01')
    src=R/'guest_msvcrt_v67.c';assert not src.exists();src.write_text(text)
    compiled=build(src,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout;names={v.split()[-1]:int(v.split()[0],16) for v in nm.splitlines() if len(v.split())==3}
    launcher=(R/'bootstrap_msvcrt_v66.c').read_text().replace('B66MSVC.EXE','B67MSVC.EXE').replace('B66L000.BIN','B67L000.BIN').replace('0x66b00706','0x67b00701');launchsrc=R/'bootstrap_msvcrt_v67.c';assert not launchsrc.exists();launchsrc.write_text(launcher);launch=build(launchsrc,out/'bootstrap.exe',['-lkernel32','-Wl,--image-base,0x600000'])
    original,alternative=[Path(e['source']) for e in prior['extra_files'][:2]]
    assert sha(original)==prior['extra_files'][0]['SHA256'] and sha(alternative)==prior['extra_files'][1]['SHA256']
    pe=dependency('pefile').PE(str(original));exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name};payload=dependency('pefile').PE(str(out/'probe.exe'))
    result=dict(prior);result.update(compiled);result.update(ready_VA=names['_v67_ready'],phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],ready_bytes=payload.get_data(names['_v66_checkpoint_ready']-payload.OPTIONAL_HEADER.ImageBase,32).hex(),startup_payload=dict(path=launch['executable'],SHA256=launch['exe_sha256']),bootstrap=launch,owned_process_names=['b67msvc.exe'],extra_files=[dict(path='/B67ORIG.DLL',source=str(original),SHA256=sha(original)),dict(path='/B67PATCH.DLL',source=str(alternative),SHA256=sha(alternative)),dict(path='/B67MSVC.EXE',source=compiled['executable'],SHA256=compiled['exe_sha256'])],public_APIs=[dict(id=i,name=n,RVA=exports[n]) for i,n in enumerate(['_controlfp','_control87'])],expected_phases=[2,6,4,2,6,3],timing_input=0,checkpoint_guest_ms=45000,readiness_magic=0x67c0ffee,reference_SHA256=REFERENCE_SHA,wall_budget_seconds=10800,decision='Single finite two-boot campaign; admit only if functional/state/storage/stability and AA gates all pass. No search for favorable repetitions.',system_DLLs_modified=False)
    (out/'build.json').write_text(json.dumps(result,indent=2));print('V67_MSVCRT_BOTH_PUBLIC_APIS_READY',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
