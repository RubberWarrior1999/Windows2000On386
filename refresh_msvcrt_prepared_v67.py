"""Keep wait diagnostics separate from later application activity counters."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

def main():
    folder=OUT/'msvcrt-r2';prior=json.loads((folder/'build.json').read_text())
    old=folder/'build-prepared-r1.json';assert not old.exists();old.write_text(json.dumps(prior,indent=2))
    compiled=build(Path(prior['source']),folder/'probe-diagnostic-layout-r2.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};prior.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('ready_PC','_v66_checkpoint_ready')]:prior[field]=symbols[symbol]
    pe=dependency('pefile').PE(compiled['executable']);prior['ready_bytes']=pe.get_data(prior['ready_PC']-pe.OPTIONAL_HEADER.ImageBase,32).hex();prior['extra_files'][-1].update(source=compiled['executable'],SHA256=compiled['exe_sha256'])
    prior['wait_diagnostic_fields']=dict(wait_all='row0[29]',last_error='row0[30]',individual_wait='row[2+i][28]',exit_code='row[2+i][29]')
    (folder/'build.json').write_text(json.dumps(prior,indent=2));print('MSVCRT_DIAGNOSTIC_LAYOUT_READY',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
