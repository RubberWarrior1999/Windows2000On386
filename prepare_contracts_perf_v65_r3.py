"""Exercise real Windows recovery with deliberately different transient EAX/CF."""
import json
import subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from build_checkpoint_probes_v58 import build


def main():
    out=R/'reports/performance-v65/revision-r3/windows';out.mkdir(parents=True,exist_ok=False)
    source=(R/'guest_contracts_perf_v65_r2.c').read_text()
    expected=json.loads((R/'reports/performance-v65/revision-r2/windows/build.json').read_text())
    assert sha(R/'guest_contracts_perf_v65_r2.c')==expected['source_SHA256']
    anchor='            reset(o,0,0);repair_page=region+4096;'
    assert source.count(anchor)==1
    source=source.replace(anchor,'            reset(o,0x7fffffff,0);repair_page=region+4096;')
    anchor='            if(fn(o)!=datum)failures++;note(variant);repair_armed=0;'
    assert source.count(anchor)==1
    source=source.replace(anchor,'''            {void*returned;
            __asm__ volatile("movl $0x13579bdf,%%eax;stc;pushl %1;call *%2"
                :"=&a"(returned):"r"(o),"r"(fn):"ecx","edx","cc","memory");
            if(returned!=datum)failures++;}note(variant);repair_armed=0;''')
    source=source.replace('if(repair_count!=1||get(o+12)!=1)failures++;',
                          'if(repair_count!=1||get(o+12)!=0x80000000)failures++;')
    target=R/'guest_contracts_perf_v65_r3.c';assert not target.exists();target.write_text(source)
    manifest=build(target,out/'profile.exe',['-lkernel32']);cc=Path(manifest['arguments'][0])
    symbols=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'profile.exe')],
        capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    manifest.update(source_SHA256=sha(target),header_SHA256=sha(R/'consumer_fragments_v65.h'),
        phase_VA=next(int(x.split()[0],16) for x in symbols.splitlines() if x.split()[-1]=='_v65_phase'),
        blobs=expected['blobs'],original_module_SHA256=expected['original_module_SHA256'],
        fixture_base=expected['fixture_base'],system_DLLs_patched=False,
        scheduling_profile=expected['scheduling_profile'],imports=expected['imports'],
        recovery_seed_counter=0x7fffffff,recovery_seed_EAX=0x13579bdf,recovery_seed_CF=1,
        recovery_expected_counter=0x80000000,prior_payloads_preserved=True)
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V65_R3_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
