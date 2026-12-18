"""Attach a read-only observer to the existing VM; never launch or close a VM."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,sys,time
from pathlib import Path
from run_original_boot_v66 import HistoricalReader,probe,active_system,Memory,dependency,fnv
from storage_budget_v66 import OUT
from perf_storage_v59 import sha

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());build=json.loads((case/'build.json').read_text());held=json.loads((case/'observer-held.json').read_text());assert held['VM_pid']==owner['pid'];assert not (case/'result.json').exists();assert not (case/'checkpoint-3.json').exists()
    r=HistoricalReader();k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];h=k.OpenProcess(0x100c10,False,owner['pid']);assert h;paused=False
    result=dict(status='PENDING',VM_pid=owner['pid'],attached_unix=time.time(),source_SHA256=sha(Path(__file__)),source_payload_SHA256=build['exe_sha256'],guest_memory_written=False,VM_launched=False,VM_closed=False,checkpoints=[])
    (case/'attached-observer-start.json').write_text(json.dumps(result,indent=2))
    try:
        base=r.base(h);began=time.monotonic();pe=dependency('pefile').PE(build['executable'])
        while time.monotonic()-began<1800:
            assert k.WaitForSingleObject(h,0)==258,'VM exited before ready checkpoint'
            assert r.nt.NtSuspendProcess(h)==0;paused=True
            try:
                ram=r.capture(h,base);actual_cr3=r.value(h,base,'cr3','<I');system=active_system(ram,actual_cr3);km=Memory(ram,int(system['CR3'],16));captured=None
                for p in system.get('processes',[]):
                    if p['name'].lower()!='b43probe.exe':continue
                    m=Memory(ram,km.d(int(p['eprocess'],16)+0x18));values=list(struct.unpack('<16I',m.read(build['phase_VA'],64)))
                    assert values[0]==0x66a0d00d and values[2]==p['pid'] and m.read(values[4]+0x20,8)==struct.pack('<2I',values[2],values[3])
                    if values[15]!=0x66ba5ead:continue
                    assert values[1]==3 and values[7]==0
                    record=m.read(build['baseline_VA'],128);v=list(struct.unpack('<32I',record));assert v[0]==0x66ba5001 and v[1]==3 and v[3]==0 and fnv(record[:124])==v[31]
                    live=[]
                    for sec in pe.sections:
                        if sec.Name.startswith((b'.text',b'.rdata')):
                            expected=sec.get_data()[:sec.Misc_VirtualSize];live.append(dict(section=sec.Name.rstrip(b'\0').decode(),matches=m.read(pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress,len(expected))==expected))
                    windows=[]
                    for window in build['kernel_live_windows']:
                        expected=bytes.fromhex(window['bytes']);actual=km.read(0x80400000+window['RVA'],len(expected));windows.append(dict(name=window['name'],RVA=window['RVA'],actual=actual.hex(),expected=expected.hex(),matches=actual==expected))
                    assert all(s['matches'] for s in live+windows)
                    captured=dict(sequence=3,observed_unix=time.time(),source_payload_SHA256=build['exe_sha256'],phase=values,baseline=v,live_image_sections=live,kernel_live_windows=windows,boot_timer_period_diagnostic=km.d(0x80476064),system=system,RAM_SHA256=hashlib.sha256(ram).hexdigest(),native_maintenance=list(struct.unpack('<16I',m.read(build['maintenance_VA'],64))),rows_raw=m.read(build['rows_VA'],6144).hex(),coherent_stopped_snapshot=True,exe_SHA256=sha(r.exe),attached_observer_source_SHA256=result['source_SHA256'])
                    break
            except ValueError as error:
                # Startup pages can be nonresident. Wait for actual readable
                # contents, as the original observer does; never invent bytes.
                captured=None;system=dict(processes=[])
                print('ATTACHED_NONRESIDENT_SAMPLE',repr(error),flush=True)
            finally:assert r.nt.NtResumeProcess(h)==0;paused=False
            if captured:
                path=case/'checkpoint-3-RAM.gz';path.write_bytes(gzip.compress(ram,compresslevel=1));assert gzip.decompress(path.read_bytes())==ram;captured['RAM_archive_SHA256']=sha(path);(case/'checkpoint-3.json').write_text(json.dumps(captured,indent=2));result.update(status='CHECKPOINT3_CAPTURED',checkpoints=[3],checkpoint_SHA256=sha(case/'checkpoint-3.json'));print('ATTACHED_WARM_CHECKPOINT3_ZERO_FAILURES',flush=True);return
            print('ATTACHED_PROGRESS',round(time.monotonic()-began),[p['name'] for p in system.get('processes',[])],flush=True);time.sleep(10)
        raise RuntimeError('Bounded attached checkpoint wait incomplete')
    except Exception as error:result.update(status='OBSERVER_ERROR',error=repr(error));raise
    finally:
        if paused:r.nt.NtResumeProcess(h)
        k.CloseHandle(h);result['finished_unix']=time.time();(case/'attached-observer-result.json').write_text(json.dumps(result,indent=2))

if __name__=='__main__':main(int(sys.argv[1]))
