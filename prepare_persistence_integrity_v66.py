"""Small verifier for a genuine Windows-initiated clean reboot."""
import json,subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from prepare_storage_integrity_v66 import FIELDS
from storage_budget_v66 import OUT,admit


def main():
    admit(4<<20,'small');out=OUT/'persistence-diagnostic-r2';out.mkdir(exist_ok=False)
    manifest=build(R/'guest_persistence_integrity_v66.c',out/'probe.exe',['-lkernel32','-ladvapi32','-luser32'])
    cc=Path(manifest['arguments'][0]);result=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000)
    names={line.split()[-1]:int(line.split()[0],16) for line in result.stdout.splitlines() if len(line.split())==3}
    pe=dependency('pefile').PE(str(out/'probe.exe'));imports={}
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        module=d.dll.decode().lower();source=R/'reports/performance-v62/active'/module
        raw=None
        if source.exists():raw=source.read_bytes()
        else:
            from cleanup_media_perf_v62 import KEEP
            from recover_windows_v57x import FAT16
            fs=FAT16(KEEP)
            try:raw=fs.content('/WINNT.1/SYSTEM32/'+module)
            finally:fs.close()
        imports[module]=[i.name.decode() for i in d.imports]
        available={e.name.decode() for e in dependency('pefile').PE(data=raw).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        assert set(imports[module])<=available
    manifest.update(imports=imports,included_source_SHA256=sha(R/'guest_storage_integrity_v66.c'),
        phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=pe.get_data(names['_v66_checkpoint_ready']-pe.OPTIONAL_HEADER.ImageBase,32).hex(),fields=FIELDS,
        experiment='persistence-diagnostic-r2',existing_48_files_rewritten=False,system_DLLs_modified=False,
        reboot='ExitWindowsEx(EWX_REBOOT,0) with normal shutdown privilege; no FORCE flag',
        evidence='Both process markers, all48 file comparisons, new System6006 and6005 event record numbers, RAW byte comparison')
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_REBOOT_VERIFIER_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
