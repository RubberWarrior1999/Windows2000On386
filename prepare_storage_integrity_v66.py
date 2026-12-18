"""Build one bounded I/O diagnostic, not a new disk or system-DLL patch."""
import json
from pathlib import Path
import subprocess
from perf_storage_v59 import R,sha
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
from storage_budget_v66 import OUT,admit

FIELDS='id mode form size blocks flags write_calls requested written write_errors user_changes immediate_bad reopen_bad flushed_bad after_driver_bad first_bad_offset first_expected first_actual last_error last_input_crc last_return_crc completed read_errors reserved23 raw_volume_error raw_volume_flush_ok raw_before_volume_flush raw_after_volume_flush post_driver_raw_before_flush post_driver_raw_after_flush reserved30 record_crc'.split()


def main():
    admit(4<<20,'small');out=OUT/'io-diagnostic';out.mkdir(exist_ok=True)
    assert not (out/'build.json').exists() and not (out/'probe.exe').exists()
    source=R/'guest_storage_integrity_v66.c';manifest=build(source,out/'probe.exe',['-lkernel32'])
    cc=Path(manifest['arguments'][0]);symbols=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),
        '--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in symbols.splitlines() if len(line.split())==3}
    pe=dependency('pefile').PE(str(out/'probe.exe'));kernel=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'))
    available={x.name.decode() for x in kernel.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT}
    assert all(k.lower()=='kernel32.dll' for k in imports)
    assert all(name in available for values in imports.values() for name in values)
    assert len(FIELDS)==32
    manifest.update(imports=imports,header_SHA256=sha(R/'consumer_fragments_v65.h'),
        phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],
        ready_PC=names['_v66_checkpoint_ready'],ready_bytes=pe.get_data(names['_v66_checkpoint_ready']-pe.OPTIONAL_HEADER.ImageBase,32).hex(),
        rows=48,row_bytes=128,fields=FIELDS,expected_guest_files_total_bytes=3*2*2*(64*320+512*48+4096*8+16384*2),
        system_DLLs_modified=False,raw_sector_writes=False,volume_lock_or_dismount=False,
        before_and_after_PIT_instrumentation_checks=True,guest_shutdown_clean_certified=False)
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_IO_BUILT',manifest['exe_sha256'],manifest['expected_guest_files_total_bytes'],flush=True)


if __name__=='__main__':main()
