"""Publish thread results before prolonged load, and preserve prepared builds."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    folder=OUT/'reference-stress';old=json.loads((folder/'build.json').read_text());(folder/'build-prepared-r2.json').write_text(json.dumps(old,indent=2));text=Path(old['source']).read_text();anchor='reference_threads();reference_file(seq);';assert text.count(anchor)==1
    text=text.replace(anchor,'''reference_threads();
 {DWORD j;for(j=0;j<48;j++){v67_stress_rows[j][0]=j;v67_stress_rows[j][31]=fnv((BYTE*)v67_stress_rows[j],124);}v67_diagnostic[63]=fnv((BYTE*)v67_diagnostic,252);}
 v66_phase[1]=1;v66_phase[7]=failures;v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=1;v67_ready[3]=1;Sleep(90000);v67_ready[3]=0;
 if(failures){privilege();ExitWindowsEx(EWX_SHUTDOWN,0);ExitProcess(97);}
 reference_file(seq);''')
    text=text.replace(')))failures++;',"))){v66_baseline[14]=GetLastError();v66_baseline[15]++;failures++;}")
    src=R/'guest_reference_stress_v67_r3.c';assert not src.exists();src.write_text(text);compiled=build(src,folder/'probe-early-diagnostic.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout;symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};old.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:old[field]=symbols[symbol]
    old.update(expected_phases=[1,2,1,3],early_thread_diagnostics=True,errors_trigger_native_shutdown_before_prolonged_load=True);(folder/'build.json').write_text(json.dumps(old,indent=2));print('REFERENCE_EARLY_DIAGNOSTICS_READY',flush=True)

if __name__=='__main__':main()
