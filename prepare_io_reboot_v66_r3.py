"""Matched48-case storage workload, then genuine Windows restart and reread."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
from prepare_storage_integrity_v66 import FIELDS


def main():
    admit(8<<20,'small');out=OUT/'io-persistence-r3';out.mkdir(exist_ok=True);assert not (out/'build.json').exists()
    prior=json.loads((OUT/'persistence-diagnostic-r2/build.json').read_text())
    source=(R/'guest_persistence_integrity_v66.c').read_text();assert sha(R/'guest_persistence_integrity_v66.c')==prior['source_sha256']
    source=source.replace('#define start unused_io_diagnostic_entry',
        '#include <windows.h>\nstatic void short_checkpoint_sleep(DWORD ms){Sleep(ms==90000?15000:ms);}\n#define Sleep short_checkpoint_sleep\n#define start unused_io_diagnostic_entry')
    source=source.replace('#undef start','#undef start\n#undef Sleep')
    original=(R/'guest_storage_integrity_v66.c').read_text();initialization=original[original.index('    code=VirtualAlloc'):original.index('    v66_phase[0]=')]
    assert source.count('    id=0;')==1;source=source.replace('    id=0;', '    if(!previous){DWORD ignored;\n'+initialization+'    }\n    id=0;')
    anchor='        DWORD*r=v66_rows[id];r[ID]=id;';assert source.count(anchor)==1
    source=source.replace(anchor,'        if(!previous){one(id++,mode,form,level,through);}else{\n'+anchor)
    anchor='r[COMPLETED]=1;r[RECORD_CRC]=fnv((BYTE*)r,124);v66_phase[8]=++id;\n    }'
    assert source.count(anchor)==1;source=source.replace(anchor,anchor+'\n    }')
    c=R/'guest_io_persistence_v66_r3.c'
    if c.exists():
        previous=out/('unexecuted-source-'+sha(c)+'.c')
        if not previous.exists():previous.write_bytes(c.read_bytes())
    c.write_text(source)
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
    manifest.update(imports=imports,phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=pe.get_data(names['_v66_checkpoint_ready']-pe.OPTIONAL_HEADER.ImageBase,32).hex(),fields=FIELDS,
        included_source_SHA256=sha(R/'guest_storage_integrity_v66.c'),header_SHA256=sha(R/'consumer_fragments_v65.h'),
        reference_write_workload='Exact same one(),48 cases, patterns, buffer rules and raw-volume comparisons as original diagnostic; no PIT child between phases',
        first_boot='Create all48 files, publish comparisons, normal ExitWindowsEx reboot',second_boot='Read/flush/raw-read exact original48 files without rewriting',
        checkpoint_sleep_guest_ms=15000,system_DLLs_modified=False,production_promoted=False)
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_IO_REBOOT_R3_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
