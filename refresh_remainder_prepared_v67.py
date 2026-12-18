"""Preserve the unexecuted preparation and bind the owned-thread guard."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    folder=OUT/'remainder-api';prior=json.loads((folder/'build.json').read_text())
    old=folder/'build-prepared-r1.json';assert not old.exists();old.write_text(json.dumps(prior,indent=2))
    compiled=build(Path(prior['source']),folder/'probe-owned-debug-r2.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};prior.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:prior[field]=symbols[symbol]
    prior['additional_record_tables'][0]['VA']=symbols['_v67_math_rows']
    for row in prior['source_headers']:row['SHA256']=sha(Path(row['path']))
    prior['restored_system_windows']=[dict(table='remainder_api_records',row=4,column=3,RVA=rva,bytes=b) for rva,b in [(0x4d922,'8bd06bd2f603da4883f808'),(0x4d8a6,'8bc86bc99c03d983f803')]]
    (folder/'build.json').write_text(json.dumps(prior,indent=2));print('REMAINDER_OWNED_DEBUG_BINDING_READY',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
