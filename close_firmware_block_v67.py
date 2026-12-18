"""Normal close of one positively identified VM blocked in pre-OS firmware."""
import ctypes as C
from ctypes import wintypes as W
import json
import sys
import time
from pathlib import Path
from run_storage_integrity_v66 import graceful_close
from v67_common import OUT,WORK,sha


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    assert not (case/'result.json').exists()
    owner=json.loads((case/'owner.json').read_text());build=json.loads((case/'build.json').read_text())
    screen=json.loads((case/'firmware-text-diagnostic.json').read_text())
    assert 'CMOS checksum error - Defaults loaded' in screen['lines']
    assert any('Press F1 to continue' in s for s in screen['lines'])
    assert sha(screen['source'])==screen['source_SHA256']
    assert build['CPU_profile']=='dx2' and Path(owner['slot']).resolve()==WORK.resolve()
    latest=json.loads((case/'historical-watch.jsonl').read_text().splitlines()[-1])
    assert time.time()-latest['unix']<20 and not latest['CR0']&0x80000000 and latest['CS_selector']==0xf000
    nvr=WORK/'nvr/486sp3g.nvr';before=nvr.read_bytes();assert len(before)==128
    k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True)
    k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD]
    k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
    k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE
    u.CloseDesktop.argtypes=[W.HANDLE]
    handle=k.OpenProcess(0x101000,False,owner['pid']);assert handle
    desktop=None
    record=dict(reason='Stable firmware checksum/defaults prompt awaits F1; no Windows checkpoint or kernel timer test',
                VM_pid=owner['pid'],latest_pre_OS_observation=latest,screen_evidence=screen,
                before_NVR_SHA256=sha(nvr),original_CMOS_reference_retained=True,
                Windows_native_shutdown_claim=False,keyboard_events_sent=False)
    try:
        buf=C.create_unicode_buffer(32768);size=W.DWORD(len(buf))
        assert k.QueryFullProcessImageNameW(handle,0,buf,C.byref(size))
        assert Path(buf.value).resolve()==Path(owner['executable']).resolve()
        assert sha(owner['executable'])=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        desktop=u.OpenDesktopW(owner['desktop'],0,False,0xc7);assert desktop
        (case/'firmware-block-close-intent.json').write_text(json.dumps(record,indent=2))
        record['normal_close']=graceful_close(desktop,owner['pid'],handle,k)
        if record['normal_close']['process_exited']:
            after=nvr.read_bytes();record['after_NVR_SHA256']=sha(nvr)
            record['NVR_changed_offsets']=[dict(offset=i,before=a,after=b) for i,(a,b) in enumerate(zip(before,after)) if a!=b]
            record['after_NVR_bytes']=len(after)
            table=json.loads((OUT.parent/'performance-v66/CMOS/checksum-table.json').read_text())['entries']
            record['post_BIOS_checksum_checks']=[dict(**e,valid=(sum(after[e['start']:e['end']+1])&65535)==int.from_bytes(after[e['destination']:e['destination']+2],'big')) for e in table]
        (case/'firmware-block-normal-close.json').write_text(json.dumps(record,indent=2))
        print(json.dumps({k:v for k,v in record.items() if k not in ['latest_pre_OS_observation','screen_evidence']},indent=2),flush=True)
    finally:
        if desktop:u.CloseDesktop(desktop)
        k.CloseHandle(handle)


if __name__=='__main__':main(int(sys.argv[1]))
