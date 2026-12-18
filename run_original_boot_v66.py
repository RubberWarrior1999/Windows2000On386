"""Exact historical emulator, one conserved disk, bounded passive diagnostics."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,os,struct,subprocess,sys,time,uuid
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit,sample
from reset_private_slot_v66 import SLOT
import recover_windows_v57x as rec
import boot_86box_private_v14 as private
import probe_private_guest_v14 as probe
from boot_profiles_v58 import Host
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_objects_v59 import Memory
from io_patterns_v66 import fnv,inspect_disk
from inspect_windows_events_v66 import parse
from audit_fat_ownership_v66 import audit
from observer_reader_perf_v63 import Reader as SymbolBase
from run_storage_integrity_v66 import graceful_close

class HistoricalReader:
    base=SymbolBase.base
    def __init__(self):
        self.exe=rec.NT4/'emulator52/86Box.exe';assert sha(self.exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        self.pe=dependency('pefile').PE(str(self.exe),fast_load=True);self.preferred=self.pe.OPTIONAL_HEADER.ImageBase
        nm=R.parent/'86box-ezra-local/deps/ucrt64/bin/nm.exe';p=subprocess.run([str(nm),'--defined-only',str(self.exe)],capture_output=True,text=True,check=True,creationflags=0x08000000);self.symbols={}
        for line in p.stdout.splitlines():
            x=line.split()
            if len(x)==3:self.symbols.setdefault(x[2],[]).append(int(x[0],16)-self.preferred)
        # Exact old MOV r,CRx handler: CR selector3 branches to this load.
        cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        select=list(md.disasm(self.pe.get_data(0xd7d60,8),self.preferred+0xd7d60));assert select[0].mnemonic=='cmp' and select[0].op_str=='al, 3' and select[1].mnemonic=='je' and int(select[1].op_str,16)==self.preferred+0xd7e80
        body=self.pe.get_data(0xd7e80,17);assert body[:3]==bytes.fromhex('488b15') and body[7:]==bytes.fromhex('480fbe43548b12891483')
        slot=0xd7e87+struct.unpack_from('<i',body,3)[0];self.symbols['cr3']=[self.pe.get_qword_at_rva(slot)-self.preferred]
        self.CR3_binding=dict(selector_RVA=0xd7d60,selector_bytes=self.pe.get_data(0xd7d60,8).hex(),load_RVA=0xd7e80,load_bytes=body.hex(),global_RVA=self.symbols['cr3'][0])
        self.nt=C.WinDLL('ntdll');self.nt.NtSuspendProcess.argtypes=[W.HANDLE];self.nt.NtSuspendProcess.restype=C.c_long;self.nt.NtResumeProcess.argtypes=[W.HANDLE];self.nt.NtResumeProcess.restype=C.c_long
    def value(self,h,base,name,fmt):
        assert len(self.symbols[name])==1;return struct.unpack(fmt,probe.read(h,base+self.symbols[name][0],struct.calcsize(fmt)))[0]
    def capture(self,h,base):
        candidates=[r for r in probe.regions(h) if r.Type==0x20000 and r.Protect==4 and (32<<20)<=r.RegionSize<=(32<<20)+4096]
        assert len(candidates)==1,'Historical unique guest RAM allocation is ambiguous';pointer=candidates[0].BaseAddress
        return b''.join(probe.read(h,pointer+i,1<<20) for i in range(0,32<<20,1<<20))

_kernel_cache=None
def kernel_binding():
    global _kernel_cache
    if _kernel_cache is None:
        source=R/'reports/performance-v62/active/ntoskrnl.exe';assert sha(source)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e';pe=dependency('pefile').PE(str(source));exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name};image=pe.get_memory_mapped_image(ImageBase=0x80400000);at=exports['KeBugCheckEx'];_kernel_cache=(exports,at,image[at:at+32])
    return _kernel_cache

def active_system(ram,cr3):
    m=Memory(ram,cr3&~4095);exports,anchor,expected=kernel_binding();base=0x80400000;assert m.read(base+anchor,32)==expected,'Live nonpaged kernel anchor differs'
    ep=m.d(base+exports['PsInitialSystemProcess']);first=ep;seen=set();processes=[]
    while ep not in seen and len(seen)<128:
        seen.add(ep)
        if m.read(ep,1)==b'\x03':processes.append(dict(name=m.read(ep+0x1fc,16).split(b'\0')[0].decode(errors='replace'),pid=m.d(ep+0x9c),eprocess=hex(ep)))
        ep=m.d(ep+0xa0)-0xa0
    assert ep==first
    return dict(kernel_present=True,kernel_base=hex(base),CR3=hex(cr3&~4095),bugcheck=[hex(v) for v in struct.unpack('<5I',m.read(base+exports['KiBugCheckData'],20))],processes=processes,source='Exact emulator CR3 selector3 load, live page tables; process list includes sentinel traversal')

def state_disk():
    fs=rec.FAT16(SLOT/'disk.img')
    try:
        boot=fs.read(fs.base,512);events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'));last=lambda n:max((x['number'] for x in events['records'] if x['source']=='EventLog' and x['event_ID']==n),default=0)
        return dict(FAT_entry1=struct.unpack_from('<H',fs.fat,2)[0],boot25=boot[0x25],latest6005=last(6005),latest6006=last(6006),events_complete=events['all_active_records_found'])
    finally:fs.close()

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';case.mkdir(exist_ok=False);(case/'driver-source.py').write_bytes(Path(__file__).read_bytes());admit(100<<20,'large')
    build=json.loads((case.parent/'build.json').read_text());(case/'build.json').write_text(json.dumps(build,indent=2));reader=HistoricalReader();assert sha(Path(build['executable']))==build['exe_sha256']
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None;limit=time.monotonic()+120
    while lease is None and time.monotonic()<limit:
        lease=host.acquire(tokens=1,ram_mb=512)
        if lease is None:time.sleep(5)
    assert lease is not None,'Shared host lease unavailable'
    user=C.WinDLL('user32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE]
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(private.STARTUPINFO),C.POINTER(private.PROCESSINFO)];k.CreateProcessW.restype=W.BOOL;k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.CloseHandle.argtypes=[W.HANDLE];k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
    desktop=None;pi=private.PROCESSINFO();result=dict(status='PENDING',checkpoints=[]);seen=set();started=time.monotonic();last_shutdown=None
    try:
        if 'expected_disk_SHA256' in build:
            assert sha(SLOT/'disk.img')==build['expected_disk_SHA256'],'Preserve the exact declared profile disk before validation'
        elif number>=5:
            prior=json.loads((OUT/'slot-archives/v66-original52-cold-native-stop.json').read_text());assert prior['roundtrip_verified'] and sha(SLOT/'disk.img')==prior['disk_SHA256'],'Preserve exact native-stop disk before cold/warm persistence validation'
        cfg=(SLOT/'86box.cfg').read_text();assert 'cpu_family = am386dx' in cfg and 'cpu_speed = 40000000' in cfg and 'mem_size = 32768' in cfg and '.iso' not in cfg.lower()
        fs=rec.FAT16(SLOT/'disk.img')
        try:
            assert b'NOGUIBOOT' not in fs.content('/BOOT.INI').upper() and hashlib.sha256(fs.content(build['startup'])).hexdigest()==build['exe_sha256']
            if number>=5:assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/WIN32K.SYS')).hexdigest()=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92'
        finally:fs.close()
        before=state_disk();result['before_disk']=before
        (case/'plan.json').write_text(json.dumps(dict(emulator_SHA256=sha(reader.exe),config=cfg,config_SHA256=sha(SLOT/'86box.cfg'),disk_SHA256_before=sha(SLOT/'disk.img'),before_disk=before,required_checkpoints=build.get('required_checkpoints',[2,3] if number>=5 else [1]),kernel_profile=build.get('kernel_profile'),new_RAW_created=False,source_payload_SHA256=build['exe_sha256'],native_Autochk_enabled=True,animation_enabled=True,host_guest_memory_writes=False),indent=2))
        name='W2KV66Original'+uuid.uuid4().hex;desktop=user.CreateDesktopW(name,None,None,0,0xc7,None);assert desktop
        si=private.STARTUPINFO();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+name;si.dwFlags=1;si.wShowWindow=0
        args=[str(reader.exe),'--noconfirm','-P',str(SLOT),'-R',str(rec.NT4/'emulator52/roms'),'-L',str(case/'86box.log')]
        cmd=C.create_unicode_buffer(subprocess.list2cmdline(args));assert k.CreateProcessW(str(reader.exe),cmd,None,None,False,0x08000000,None,str(reader.exe.parent),C.byref(si),C.byref(pi)),C.get_last_error();k.CloseHandle(pi.hThread)
        from host_resources import bind
        bind(host.path,lease,extra=pi.dwProcessId);(case/'owner.json').write_text(json.dumps(dict(pid=pi.dwProcessId,desktop=name,executable=str(reader.exe),slot=str(SLOT)),indent=2));print('HISTORICAL_52_STARTED',pi.dwProcessId,flush=True)
        base=None
        for _ in range(20):
            try:base=reader.base(pi.hProcess);break
            except (AssertionError,OSError):time.sleep(1)
        assert base
        # Derive HALT independently from this exact old executable, never reuse v7 offsets.
        try:
            from wait_native_shutdown_v66 import halt_layout
            layout=halt_layout(reader,case)
        except Exception as error:layout=None;result['halt_layout_unavailable']=repr(error)
        while time.monotonic()-started<int(build.get('wall_budget_seconds',2400)):
            if k.WaitForSingleObject(pi.hProcess,10000)!=258:result['status']='EMULATOR_EXITED';break
            elapsed=round(time.monotonic()-started)
            if elapsed%30>=10:continue
            assert reader.nt.NtSuspendProcess(pi.hProcess)==0
            try:
                ram=reader.capture(pi.hProcess,base);actual_cr3=reader.value(pi.hProcess,base,'cr3','<I');tick=None
                try:system=active_system(ram,actual_cr3)
                except (AssertionError,ValueError,struct.error) as error:system=dict(kernel_present=False,processes=[],observation_incomplete=repr(error),actual_CR3=actual_cr3)
                # Historical helper identified this CPU block in this exact SHA.
                # Preserve bytes diagnostically; do not certify unbound fields.
                cpu_state=base+0x419d0c0;cpu_prefix=probe.read(pi.hProcess,cpu_state,432)
                observation=dict(elapsed=elapsed,model_tsc=tick,processes=[p['name'] for p in system.get('processes',[])],bugcheck=system.get('bugcheck'),CPU_prefix=cpu_prefix.hex())
                phase=None
                if system.get('kernel_present') and system.get('CR3'):
                    km=Memory(ram,int(system['CR3'],16))
                    for p in system.get('processes',[]):
                        if p['name'].lower()!='b43probe.exe':continue
                        try:
                            m=Memory(ram,km.d(int(p['eprocess'],16)+0x18));values=list(struct.unpack('<16I',m.read(build['phase_VA'],64)))
                            assert values[0]==0x66a0d00d and values[2]==p['pid'] and m.read(values[4]+0x20,8)==struct.pack('<2I',values[2],values[3])
                            observation['phase']=values
                            if values[15]==0x66ba5ead and values[1] not in seen:
                                phase=values[1];record=m.read(build['baseline_VA'],128);v=list(struct.unpack('<32I',record));assert v[0]==0x66ba5001 and v[1]==phase and fnv(record[:124])==v[31]
                                live=[];pe=dependency('pefile').PE(build['executable'])
                                for sec in pe.sections:
                                    if sec.Name.startswith((b'.text',b'.rdata')):
                                        expected=sec.get_data()[:sec.Misc_VirtualSize];live.append(dict(section=sec.Name.rstrip(b'\0').decode(),matches=m.read(pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress,len(expected))==expected))
                                kernel_windows=[]
                                for window in build.get('kernel_live_windows',[]):
                                    expected=bytes.fromhex(window['bytes']);actual=km.read(0x80400000+window['RVA'],len(expected));kernel_windows.append(dict(name=window['name'],RVA=window['RVA'],actual=actual.hex(),expected=expected.hex(),matches=actual==expected))
                                assert all(w['matches'] for w in kernel_windows),'Declared kernel profile is not active'
                                path=case/f'checkpoint-{phase}-RAM.gz';path.write_bytes(gzip.compress(ram,compresslevel=1));assert gzip.decompress(path.read_bytes())==ram
                                evidence=dict(sequence=phase,observed_unix=time.time(),source_payload_SHA256=build['exe_sha256'],phase=values,baseline=v,live_image_sections=live,kernel_live_windows=kernel_windows,boot_timer_period_diagnostic=km.d(0x80476064),system=system,RAM_SHA256=hashlib.sha256(ram).hexdigest(),RAM_archive_SHA256=sha(path),native_maintenance=list(struct.unpack('<16I',m.read(build['maintenance_VA'],64))),rows_raw=m.read(build['rows_VA'],6144).hex(),coherent_stopped_snapshot=True,exe_SHA256=sha(reader.exe))
                                (case/f'checkpoint-{phase}.json').write_text(json.dumps(evidence,indent=2));result['checkpoints'].append(phase);seen.add(phase);print('ORIGINAL_BOOT_WORKLOAD',phase,'failures',values[7],flush=True)
                        except (ValueError,AssertionError) as error:observation['probe_incomplete']=repr(error)
                if layout:
                    observation['halted']=reader.value(pi.hProcess,base,'cpu_events','<'+str(layout['HALT_event_offset']//4+1)+'I')[-1]
                    observation['IF_high']=cpu_prefix[layout['IF_high_byte_offset']]
            finally:assert reader.nt.NtResumeProcess(pi.hProcess)==0
            with (case/'progress.jsonl').open('a') as f:f.write(json.dumps(observation)+'\n')
            print('ORIGINAL_BOOT_PROGRESS',elapsed,observation['processes'],'phase',observation.get('phase',[None,None])[1],flush=True)
            if seen:
                disk=state_disk();observation['disk']=disk
                if disk['latest6006']>disk['latest6005']>before['latest6005'] and disk['events_complete'] and disk['FAT_entry1']&0x8000 and not disk['boot25']&1:
                    if last_shutdown is None:last_shutdown=time.monotonic()
                    if time.monotonic()-last_shutdown>=30 and observation.get('halted')==1 and not observation.get('IF_high',2)&2:
                        result['status']='NATIVE_STOP_CLEAN_FLAGS_HALT_PENDING_PC_QUALIFICATION';result['native_stop_disk']=disk;break
                else:last_shutdown=None
                # A completed desktop checkpoint is not a shutdown deadline.
                # Allow the native shutdown to finish within the case budget.
        if result['status']=='PENDING':result['status']='BOUNDED_OBSERVATION_INCOMPLETE'
    except Exception as error:result['error']=repr(error);result['status']='HARNESS_ERROR';raise
    finally:
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:
                close=graceful_close(desktop,pi.dwProcessId,pi.hProcess,k);result['host_close']=close
                if not close['process_exited']:k.TerminateProcess(pi.hProcess,0);k.WaitForSingleObject(pi.hProcess,5000);result['forced_owned_close']=True
            k.CloseHandle(pi.hProcess)
        if desktop:user.CloseDesktop(desktop)
        host.release(lease);host.close();result['elapsed_host_seconds']=time.monotonic()-started
        (case/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)

if __name__=='__main__':main(int(sys.argv[1]))
