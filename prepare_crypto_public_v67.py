"""Execute existing real APIs with owned retry diagnostics; no catalog growth."""
import json,subprocess
from pathlib import Path
from v67_common import *
from build_checkpoint_probes_v58 import build

def main():
    folder=OUT/'crypto-public';folder.mkdir(exist_ok=False)
    prior=json.loads((R/'reports/performance-v66/crypto-api/build.json').read_text())
    text=Path(prior['source']).read_text()
    text=text.replace('volatile DWORD v66_phase[16];','volatile DWORD v66_phase[16];\nvolatile DWORD v67_ready[4];')
    text=text.replace('Sleep(15000);','v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;Sleep(90000);v67_ready[3]=0;')
    old='if(WaitForMultipleObjects(4,threads,TRUE,300000)!=WAIT_OBJECT_0){failures++;ExitProcess(97);}'
    new='{DWORD wait;SetLastError(0);wait=WaitForMultipleObjects(4,threads,TRUE,300000);v66_rows[0][20+active_variant]=wait;v66_rows[0][22+active_variant]=GetLastError();if(wait-WAIT_OBJECT_0>=4){failures++;checkpoint(3);ExitProcess(97);}}'
    assert text.count(old)==1;text=text.replace(old,new)
    text=text.replace('if(!GetExitCodeThread(threads[i],&code)||code)failures++;','if(WaitForSingleObject(threads[i],5000)!=WAIT_OBJECT_0||!GetExitCodeThread(threads[i],&code)||code)failures++;')
    text=text.replace('static BYTE event_buffer[65536];','#include "crypto_recovery_v67.h"\nstatic BYTE event_buffer[65536];')
    text=text.replace('contexts(variant);stores(variant);concurrency();','contexts(variant);stores(variant);concurrency();crypto_parent_lifetime(variant);crypto_retry_cases(variant);')
    text=text.replace('B66CRBT.BIN','B67CRBT.BIN').replace('0x66c1ea06','0x67c1ea06')
    text=text.replace('GetWindowsDirectoryA(windows,260);boot_state(windows[0]);','if(!VirtualLock((void*)v67_ready,sizeof(v67_ready)))failures++;\n    {BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]==\'.\'&&s[j].Name[1]==\'r\'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;}\n    GetWindowsDirectoryA(windows,260);boot_state(windows[0]);')
    src=R/'guest_crypto_public_v67.c';assert not src.exists();src.write_text(text)
    compiled=build(src,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lcrypt32']);cc=Path(compiled['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',compiled['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={r.split()[-1]:int(r.split()[0],16) for r in nm.splitlines() if len(r.split())==3};prior.update(compiled)
    prior.update(family='crypto-public',ready_VA=symbols['_v67_ready'],phase_VA=symbols['_v66_phase'],rows_VA=symbols['_v66_rows'],extra_files=[],owned_process_names=['b43probe.exe'],readiness_magic=0x67c0ffee,expected_phases=[2,4,2,3],has_timed_work=False,diagnostic_continue_on_error=True,wall_budget_seconds=10800,checkpoint_guest_ms=90000,reference_SHA256=REFERENCE_SHA,admission='Conditional diagnostic only; global stack/exception-observer/provider gates remain open',four_retry_cases=['primary RO','primary NOACCESS','child RO','child NOACCESS'],unsupported_layout_marked_explicitly=True,all_old_evidence_preserved=True)
    prior['source_headers']=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['certificate_bytes_v66.h','crypto_recovery_v67.h']]
    (folder/'build.json').write_text(json.dumps(prior,indent=2));print('CRYPTO_PUBLIC_OWNED_RETRY_CAMPAIGN_BUILT',compiled['exe_sha256'],flush=True)

if __name__=='__main__':main()
