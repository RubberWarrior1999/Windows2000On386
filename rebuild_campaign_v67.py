"""Retain superseded preparations and rebind a small compiled consumer."""
import json,subprocess,sys
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

def main(name,revision):
    assert name.replace('-','').isalnum() and revision.replace('-','').isalnum()
    folder=OUT/name;prior=json.loads((folder/'build.json').read_text());saved=folder/('build-prepared-'+revision+'.json');assert not saved.exists();saved.write_text(json.dumps(prior,indent=2))
    source=Path(prior['source']);libraries=prior['arguments'][prior['arguments'].index(str(source))+1:]
    compiled=build(source,folder/('probe-'+revision+'.exe'),libraries);old_exe=prior['executable']
    cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};prior.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows'),('ready_PC','_v66_checkpoint_ready')]:
        if field in prior:prior[field]=symbols[symbol]
    if 'ready_PC' in prior:
        pe=dependency('pefile').PE(compiled['executable']);prior['ready_bytes']=pe.get_data(prior['ready_PC']-pe.OPTIONAL_HEADER.ImageBase,32).hex()
    for table in prior.get('additional_record_tables',[]):
        table['VA']=symbols[table.get('symbol','_v67_math_rows')]
    for row in prior.get('source_headers',[]):row['SHA256']=sha(Path(row['path']))
    for row in prior.get('extra_files',[]):
        if row['source']==old_exe:row.update(source=compiled['executable'],SHA256=compiled['exe_sha256'])
    if prior.get('startup_payload',{}).get('path')==old_exe:prior['startup_payload'].update(path=compiled['executable'],SHA256=compiled['exe_sha256'])
    (folder/'build.json').write_text(json.dumps(prior,indent=2));print('CAMPAIGN_REBOUND',name,compiled['exe_sha256'],flush=True)

if __name__=='__main__':main(*sys.argv[1:])
