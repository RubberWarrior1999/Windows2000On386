"""Restore the inherited empty BootExecute only through the actual guest API."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'io-persistence-r7';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'io-persistence-r6/build.json').read_text());old=R/'guest_persistence_v66_r6.c';assert sha(old)==prior['source_sha256']
    text=old.read_text().replace('B66RB6.BIN','B66RB7.BIN').replace('0x66c1ea06','0x66c1ea08')
    anchor='static BYTE event_buffer[65536];';assert text.count(anchor)==1
    text=text.replace(anchor,'#include "native_boot_check_v66.h"\n'+anchor)
    anchor='    volume_check(26,FALSE);volume_check(27,TRUE);';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'\n    native_boot_check(previous);')
    source=R/'guest_persistence_v66_r7.c';assert not source.exists();source.write_text(text)
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32']);cc=Path(result['arguments'][0])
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
    for key in ['fields','included_source_SHA256','header_SHA256','checkpoint_sleep_guest_ms','system_DLLs_modified','production_promoted','final_native_shutdown_required','ordered_events']:result[key]=prior[key]
    result.update(imports=imports,phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),existing48files_rewritten=False,
        predecessor_source_SHA256=prior['source_sha256'],new_marker_only='/B66RB7.BIN',
        maintenance_header_SHA256=sha(R/'native_boot_check_v66.h'),
        additional_records=[dict(name='native-autocheck-maintenance',VA=names['_v66_maintenance'],DWORDs=16,magic=0x66fa7007,FNV_body_bytes=60)],
        native_maintenance='Restore standard BootExecute REG_MULTI_SZ autocheck autochk * on first boot; native query validates it on second; query FSCTL_IS_VOLUME_DIRTY; never clear FAT or BPB flags from host',
        admission='Requires native Autochk evidence and complete file/FAT/hive audit; protected master and ISO unchanged')
    (out/'build.json').write_text(json.dumps(result,indent=2));print('NATIVE_AUTOCHECK_RESTORATION_PROBE_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
