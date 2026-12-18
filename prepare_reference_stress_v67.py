"""Stock-CRT reference control: exact wait diagnostics and sustained Win32 load."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

def main():
    out=OUT/'reference-stress';out.mkdir(exist_ok=False)
    header=(R/'stability_msvcrt_v66.h').read_text().replace('B66APP.TXT','B67SAPP.TXT').replace('V66_CHILD_OK','V67_CHILD_OK').replace('<60000','<600000');(R/'stability_reference_v67.h').write_text(header)
    text=(R/'guest_original_boot_timer200_v66.c').read_text();text=text.replace('volatile DWORD v66_baseline[32];','volatile DWORD v66_baseline[32];\nvolatile DWORD v67_ready[4];\nvolatile DWORD v67_diagnostic[64];\nDWORD v67_stress_rows[48][32];\nstatic HMODULE v67_stock_modules[2];\ntypedef unsigned (__cdecl *CONTROL)(unsigned,unsigned);\n#define modules v67_stock_modules\n#define v66_rows v67_stress_rows\n#include "stability_reference_v67.h"\n#undef v66_rows\n#undef modules\n#include "reference_threads_v67.h"')
    text=text.replace("p[6]='V'","p[6]='R'").replace('for(seq=1;seq<=3;seq++)','for(seq=2;seq<=3;seq++)')
    anchor='volume_check(26,FALSE);native_boot_check(TRUE);graphics();';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'reference_threads();reference_file(seq);\n v67_stock_modules[0]=LoadLibraryA("msvcrt.dll");v67_stock_modules[1]=v67_stock_modules[0];if(!v67_stock_modules[0])failures++;else stability_campaign();\n {DWORD j;v67_stress_rows[0][28]=(DWORD)v67_stock_modules[0];for(j=0;j<48;j++){v67_stress_rows[j][0]=j;v67_stress_rows[j][31]=fnv((BYTE*)v67_stress_rows[j],124);}v67_diagnostic[63]=fnv((BYTE*)v67_diagnostic,252);}')
    anchor='v66_phase[1]=seq;v66_phase[7]=failures;v66_phase[15]=0x66ba5ead;';assert text.count(anchor)==1;text=text.replace(anchor,anchor+'\n v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=seq;v67_ready[3]=1;')
    text=text.replace('Sleep(90000);if(!failures&&ExitWindowsEx(seq==2?EWX_REBOOT:EWX_SHUTDOWN,0))','Sleep(90000);v67_ready[3]=0;if(ExitWindowsEx(failures?EWX_SHUTDOWN:(seq==2?EWX_REBOOT:EWX_SHUTDOWN),0))')
    src=R/'guest_reference_stress_v67.c';src.write_text(text);result=build(src,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(result['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout;symbols={s.split()[-1]:int(s.split()[0],16) for s in nm.splitlines() if len(s.split())==3};fields=['id','kind','n','mismatches']+['field'+str(i) for i in range(4,31)]+['record_crc'];result.update(family='reference-stress',fields=fields,phase_VA=symbols['_v66_phase'],ready_VA=symbols['_v67_ready'],rows_VA=symbols['_v66_rows'],baseline_VA=symbols['_v66_baseline'],maintenance_VA=symbols['_v66_maintenance'],diagnostic_VA=symbols['_v67_diagnostic'],stress_rows_VA=symbols['_v67_stress_rows'],extra_files=[],owned_process_names=['b43probe.exe'],readiness_magic=0x67c0ffee,expected_phases=[2,3],has_timed_work=False,diagnostic_continue_on_error=True,wall_budget_seconds=10800,checkpoint_guest_ms=90000,stability_guest_ms_per_boot=600000,source_reference_SHA256=REFERENCE_SHA,system_DLLs_modified=False,private_CRTs_loaded=False,thread_diagnostic='WaitAll return and immediate GetLastError; individual waits and exit codes; worker counters and hashes',errors_trigger_native_shutdown=True);(out/'build.json').write_text(json.dumps(result,indent=2));print('REFERENCE_STRESS_BUILT',result['exe_sha256'],flush=True)

if __name__=='__main__':main()
