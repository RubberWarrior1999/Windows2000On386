"""Read-only48-file durability campaign after relocating the unchanged HAL."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'io-persistence-r5';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'io-persistence-r4/build.json').read_text());old=R/'guest_io_persistence_v66_r4.c';assert sha(old)==prior['source_sha256'];text=old.read_text()
    begin=text.index('    if(!previous){DWORD ignored;');end=text.index('    id=0;',begin);text=text[:begin]+text[end:]
    anchor='if(!previous){one(id++,mode,form,level,through);}else{';assert text.count(anchor)==1;text=text.replace(anchor,'{ /* Both boots verify the original files without rewriting them. */')
    text=text.replace('B66RBT.BIN','B66RB5.BIN').replace('0x66c1ea01','0x66c1ea05')
    source=R/'guest_persistence_v66_r5.c';assert not source.exists();source.write_text(text)
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32']);cc=Path(result['arguments'][0])
    raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in raw.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    for key in ['fields','included_source_SHA256','header_SHA256','checkpoint_sleep_guest_ms','system_DLLs_modified','production_promoted','final_native_shutdown_required','ordered_events','imports']:result[key]=prior[key]
    result.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),
        existing48files_rewritten=False,first_boot='Read and compare original R4files, then normal reboot',second_boot='Read same original files after warm boot, then clean native shutdown',
        predecessor_source_SHA256=prior['source_sha256'],new_marker_only='/B66RB5.BIN')
    (out/'build.json').write_text(json.dumps(result,indent=2));print('V66_READONLY_DURABILITY_R5_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
