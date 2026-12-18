"""One justified corrected campaign after documenting the WaitAll harness bug."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    prior=json.loads((OUT/'msvcrt/build.json').read_text())
    folder=OUT/'msvcrt-r2';folder.mkdir(exist_ok=False)
    text=Path(prior['source']).read_text()
    old='if(WaitForMultipleObjects(4,threads,TRUE,300000)!=WAIT_OBJECT_0){failures++;ExitProcess(96);}'
    new='''{DWORD wait,error;SetLastError(0);wait=WaitForMultipleObjects(4,threads,TRUE,300000);error=GetLastError();v66_rows[0][14]=wait;v66_rows[0][15]=error;
    if(wait-WAIT_OBJECT_0>=4){failures++;checkpoint(2);ExitProcess(96);}}'''
    assert text.count(old)==1;text=text.replace(old,new)
    old='for(i=0;i<4;i++){if(!GetExitCodeThread(threads[i],&exitcode)||exitcode)failures++;CloseHandle(threads[i]);}'
    new='for(i=0;i<4;i++){v66_rows[0][16+i]=WaitForSingleObject(threads[i],5000);exitcode=0xffffffffu;if(v66_rows[0][16+i]!=WAIT_OBJECT_0||!GetExitCodeThread(threads[i],&exitcode)||exitcode)failures++;v66_rows[0][20+i]=exitcode;CloseHandle(threads[i]);}'
    assert text.count(old)==1;text=text.replace(old,new)
    src=R/'guest_msvcrt_v67_r2.c';assert not src.exists();src.write_text(text)
    compiled=build(src,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3}
    prior.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('ready_PC','_v66_checkpoint_ready')]:prior[field]=symbols[symbol]
    from portable_arithmetic_proofs_v56 import dependency
    pe=dependency('pefile').PE(compiled['executable']);prior['ready_bytes']=pe.get_data(prior['ready_PC']-pe.OPTIONAL_HEADER.ImageBase,32).hex()
    prior['extra_files'][-1].update(source=compiled['executable'],SHA256=compiled['exe_sha256'])
    prior.update(family='msvcrt',harness_correction='Accept the documented whole WaitAll success range; record exact status and verify all four individual exits',timing_recipe_unchanged=True,decision='Single corrected finite campaign; no repeat selection based on timing outcomes; installed System32 CRT remains outside this exact-image contract')
    (folder/'build.json').write_text(json.dumps(prior,indent=2));print('MSVCRT_WAIT_CONTRACT_CORRECTED',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
