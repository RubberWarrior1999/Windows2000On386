"""Replace the artificial helper input timing with the real public API query."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration-r5';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'msvcrt-integration-r4/build.json').read_text());old=R/'guest_msvcrt_integration_v66_r4.c';assert sha(old)==prior['source_sha256']
    text=old.read_text()
    text=text.replace('static volatile DWORD sink;','static volatile DWORD sink;\nstatic CONTROL timed_public_api;')
    replacements={
      'sum+=function(0xffff);':'sum+=timed_public_api(0,0);',
      'v66_rows[10][6]=(DWORD)helpers[0];':'v66_rows[10][6]=(DWORD)timed_public_api;',
      'DWORD expected=helpers[1](0xffff);v66_rows[10][11]=expected;':
        'DWORD expected=((CONTROL)GetProcAddress(modules[1],"_controlfp"))(0,0);v66_rows[10][11]=expected;\n    {WORD cw;__asm__ volatile("fnstcw %0":"=m"(cw));v66_rows[10][12]=cw;}',
      'r[5]=0xffff;':'r[5]=0;',
      'sink=helpers[0](0xffff);':'sink=timed_public_api(0,0);',
      'static void timing(void){':'static void timing(void){\n    timed_public_api=(CONTROL)GetProcAddress(modules[0],"_controlfp");if(!timed_public_api){failures++;return;}',
    }
    for old_text,new_text in replacements.items():
        assert text.count(old_text)==1,(old_text,text.count(old_text));text=text.replace(old_text,new_text)
    text=text.replace('B66MRBT.BIN','B66M5BT.BIN').replace('0x66c1ea02','0x66c1ea07')
    source=R/'guest_msvcrt_integration_v66_r5.c';assert not source.exists();source.write_text(text)
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32']);cc=Path(result['arguments'][0])
    raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in raw.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    for key in ['header_SHA256','fields','extra_files','contract_SHA256','deployment','functional','exceptions','public_API','system_DLLs_modified','production_promoted','reboot','timing_source_image','measurement_kind','priority','checkpoint_sleep_guest_ms','final_native_shutdown_required','stability_header_SHA256','stability','ordered_restart_events','imports']:
        result[key]=prior[key]
    private=dependency('pefile').PE(prior['extra_files'][0]['source']);entry=next(e.address for e in private.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'_controlfp')
    result.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),
        timed_subject='_controlfp(0,0), real public API at same loaded DLL address; actual native x87 CW recorded per boot',
        public_API_RVA=entry,timing_input=0,
        timing='36 paired rows,16384/65536/262144 public queries;6AA and3ABBA+3BAAB per load; same actual pinned image pages; no work-loop snapshots',
        predecessor_source_SHA256=prior['source_sha256'],prepared_R4_not_executed=True)
    (out/'build.json').write_text(json.dumps(result,indent=2));print('REAL_PUBLIC_API_MSVCRT_TIMING_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
