"""Certify the direct AT shutdown state before flushing the owned emulator file."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,sys,time
from pathlib import Path
from run_original_boot_v66 import HistoricalReader,probe,kernel_binding,state_disk,graceful_close
from watch_historical_boot_v66 import bind
from storage_budget_v66 import OUT
from perf_storage_v59 import sha

ROOT=OUT/'original-boot'
def phrase(video):
    return b''.join(video[y*320+100:y*320+224] for y in range(278,296))

def main(number,reference_path=None,allow_workload_errors=False):
    case=ROOT/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());plan=json.loads((case/'plan.json').read_text());assert not (case/'result.json').exists();ref=Path(reference_path) if reference_path else ROOT/'run06/watch-1796571681.VRAM.gz';reference=gzip.decompress(ref.read_bytes());signature=hashlib.sha256(phrase(reference)).hexdigest();reference_record=dict(source=str(ref),source_SHA256=sha(ref),VRAM_SHA256=hashlib.sha256(reference).hexdigest(),region=dict(x=200,y=278,width=248,height=18),phrase_region_SHA256=signature,qualification='Visually reviewed native Windows2000 It is now safe to turn off your computer screen; same fixed640x480 VGA profile')
    path=ROOT/'safe-shutdown-screen-reference.json'
    if path.exists():assert json.loads(path.read_text())==reference_record
    else:path.write_text(json.dumps(reference_record,indent=2))
    required=plan.get('required_checkpoints',[1]);assert all((case/f'checkpoint-{s}.json').exists() for s in required)
    workload_errors=[]
    for seq in required:
        cp=json.loads((case/f'checkpoint-{seq}.json').read_text());phase=cp['phase']['values'] if isinstance(cp['phase'],dict) else cp['phase'];workload_errors.append(dict(checkpoint=seq,failures=phase[7]))
        if not allow_workload_errors:assert phase[7]==0
        if 'baseline' in cp:
            if not allow_workload_errors:assert cp['baseline'][3]==0
        else:assert cp['all_RAM_record_checksums_valid'] and cp['RAM_roundtrip_verified']
    r=HistoricalReader();layout=bind(r,case);ex,anchor,expected=kernel_binding();device=json.loads(sorted(case.glob('video-*.json'))[-1].read_text())['device'];k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE;u.CloseDesktop.argtypes=[W.HANDLE];h=k.OpenProcess(0x100c10,False,owner['pid']);assert h;paused=False;rows=[]
    try:
        ram_bytes=plan.get('memory_bytes',32<<20);assert ram_bytes in [32<<20,128<<20]
        base=r.base(h);regions=[v for v in probe.regions(h) if v.Type==0x20000 and v.Protect==4 and ram_bytes<=v.RegionSize<=ram_bytes+4096];assert len(regions)==1;ram=regions[0].BaseAddress
        for _ in range(3):
            assert r.nt.NtSuspendProcess(h)==0;paused=True;cpu=probe.read(h,base+layout['CPU_state_RVA'],432);d=lambda at:struct.unpack_from('<I',cpu,at)[0];cr3=r.value(h,base,'cr3','<I')&~4095;pc=(d(68)+d(252))&0xffffffff;assert d(396)&0x80000001==0x80000001 and not cpu[401]&2 and not cpu[402]&2 and struct.unpack_from('<H',cpu,262)[0]&3==0
            def physical32(at):
                assert 0<=at<=ram_bytes-4;return struct.unpack('<I',probe.read(h,ram+at,4))[0]
            def virtual(va,n):
                out=bytearray()
                while n:
                    pd=physical32(cr3+(va>>22)*4);assert pd&1
                    if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
                    else:
                        pt=physical32((pd&~4095)+((va>>12)&1023)*4);assert pt&1;at=(pt&~4095)+(va&4095)
                    size=min(n,4096-(va&4095));assert 0<=at and at+size<=ram_bytes;out.extend(probe.read(h,ram+at,size));va+=size;n-=size
                return bytes(out)
            assert pc==0x80066b8d and virtual(pc,3)==bytes.fromhex('f4c3cc');assert virtual(0x80400000+anchor,32)==expected;bug=list(struct.unpack('<5I',virtual(0x80400000+ex['KiBugCheckData'],20)));assert bug==[0]*5;video=probe.read(h,device['vram'],0x40000);assert hashlib.sha256(phrase(video)).hexdigest()==signature
            assert r.nt.NtResumeProcess(h)==0;paused=False;disk=state_disk();assert disk['FAT_entry1']&0x8000 and not disk['boot25']&1 and disk['latest6005']>plan['before_disk']['latest6005'];rows.append(dict(unix=time.time(),CPU_PC=pc,CR3=cr3,CR0=d(396),IF_enabled=False,HAL_HLT=True,bugcheck=bug,native_safe_shutdown_phrase_region_matches=True,disk=disk));time.sleep(1)
        certificate=dict(observed=True,kernel_shutdown_observed=True,filesystem_clean_mark=True,source='Three coherent HAL HLT/IF0/paging/ring0 samples; zero bugcheck; visually qualified native safe-poweroff text; clean FAT and BPB; fresh functional checkpoints',Event6006_required=False,Event6006_present_before_emulator_close=rows[-1]['disk']['latest6006']>rows[-1]['disk']['latest6005'],reference=reference_record,evidence=rows,guest_memory_written=False,scope='Native Windows AT safe-poweroff state, not automatic physical ATX power removal')
        certificate['workload_results']=workload_errors;certificate['workload_errors_allowed_for_power_state_only']=allow_workload_errors
        (case/'native-clean-shutdown-qualified.json').write_text(json.dumps(certificate,indent=2));desktop=u.OpenDesktopW(owner['desktop'],0,False,0xc7);assert desktop
        try:close=graceful_close(desktop,owner['pid'],h,k);assert close['process_exited'];(case/'qualified-stop-host-close.json').write_text(json.dumps(close,indent=2))
        finally:u.CloseDesktop(desktop)
        certificate['disk_after_emulator_close']=state_disk();certificate['Event6006_present_after_emulator_close']=certificate['disk_after_emulator_close']['latest6006']>certificate['disk_after_emulator_close']['latest6005'];(case/'native-clean-shutdown-qualified.json').write_text(json.dumps(certificate,indent=2));print(json.dumps(certificate,indent=2),flush=True)
    finally:
        if paused:r.nt.NtResumeProcess(h)
        k.CloseHandle(h)

if __name__=='__main__':main(int(sys.argv[1]))
