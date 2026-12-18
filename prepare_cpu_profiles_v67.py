"""Four bounded boot-first probes, archived 486 boards, original50ms kernel."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency
from run_contracts_perf_v65_r2 import PROFILES

def main():
    fs=FAT16(BASE/'disk.img')
    try:kernel=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')
    finally:fs.close()
    assert __import__('hashlib').sha256(kernel).hexdigest()=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    pe=dependency('pefile').PE(data=kernel)
    common=OUT/'cpu-profiles';common.mkdir(exist_ok=False)
    header=(R/'stability_reference_v67.h').read_text().replace('<600000','<10000')
    hp=R/'stability_cpu_v67.h';assert not hp.exists();hp.write_text(header)
    baseline=json.loads((OUT/'reference-stress/build.json').read_text())
    for profile,letter in zip(['dx2','dx4','am5x86-133','am5x86-160'],'DEFG'):
        folder=OUT/('cpu-'+profile);folder.mkdir(exist_ok=False)
        hname='reference_cpu_'+profile.replace('-','_')+'_v67.h'
        htext=(R/'reference_threads_v67_r4.h').read_text().replace('B67SIO.BIN','B67'+letter+'IO.BIN')
        (R/hname).write_text(htext)
        text=Path(baseline['source']).read_text().replace('"reference_threads_v67_r4.h"','"'+hname+'"').replace('"stability_reference_v67.h"','"stability_cpu_v67.h"').replace("p[6]='R'","p[6]='"+letter+"'")
        src=R/('guest_cpu_'+profile.replace('-','_')+'_v67.c');assert not src.exists();src.write_text(text)
        compiled=build(src,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
        symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};record=dict(baseline);record.update(compiled)
        for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:record[field]=symbols[symbol]
        machine,family,hz,multi,fpu=PROFILES[profile]
        record.update(CPU_profile=profile,memory_bytes=128<<20,configured_cpu=dict(family=family,hz=hz,multiplier=multi,machine=machine,physical_hardware_certified=False,identity_source='Exact86Box5.2 and archived board/configuration; no physical hardware claim'),component_overrides={'V66KRNL.EXE':__import__('hashlib').sha256(kernel).hexdigest()},expected_timer_period=50,kernel_live_windows=[dict(name=name,RVA=rva,bytes=pe.get_data(rva,n).hex()) for name,rva,n in [('original50ms-call',0x1d1df,5),('original-unused-text',0x6a520,13)]],stability_guest_ms_per_boot=10000,scope='Boot-first smoke: original animation, Autochk, desktop/GDI/memory/threads, native restart/shutdown and persistence; not prolonged486 stability or comparative performance',marker_letter=letter)
        record['source_headers']=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['stability_cpu_v67.h',hname,'guest_storage_integrity_v66.c','native_boot_check_v66.h']]
        (folder/'build.json').write_text(json.dumps(record,indent=2));print('CPU_BOOT_FIRST_PREPARED',profile,compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
