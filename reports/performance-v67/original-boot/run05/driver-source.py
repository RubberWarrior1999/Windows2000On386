"""One historical VM, nonintrusive polls and coherent end-of-work checkpoints."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,subprocess,sys,time,uuid
from pathlib import Path
from v67_common import *
from qualify_reference_v67 import qualify
import run_original_boot_v66 as historical
from run_original_boot_v66 import HistoricalReader,probe,Memory,active_system,kernel_binding,dependency,private,Host
from io_patterns_v66 import fnv,inspect_disk
from run_storage_integrity_v66 import graceful_close

class LiveMemory:
    def __init__(self,h,pointer,cr3):self.h=h;self.pointer=pointer;self.cr3=cr3&~4095
    def physical(self,at,n):
        assert 0<=at and at+n<=32<<20
        return probe.read(self.h,self.pointer+at,n)
    def p(self,at):return struct.unpack('<I',self.physical(at,4))[0]
    def read(self,va,n):
        out=bytearray()
        while n:
            pd=self.p(self.cr3+(va>>22)*4)
            if not pd&1:raise ValueError('PDE nonresident')
            if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=self.p((pd&~4095)+((va>>12)&1023)*4)
                if not pt&1:raise ValueError('PTE nonresident')
                at=(pt&~4095)+(va&4095)
            take=min(n,4096-(va&4095));out.extend(self.physical(at,take));n-=take;va+=take
        return bytes(out)
    def d(self,va):return struct.unpack('<I',self.read(va,4))[0]

def find_owner(h,pointer,cr3,build):
    km=LiveMemory(h,pointer,cr3);exports,anchor,expected=kernel_binding();assert km.read(0x80400000+anchor,32)==expected
    ep=km.d(0x80400000+exports['PsInitialSystemProcess']);first=ep;seen=set()
    while ep not in seen and len(seen)<128:
        seen.add(ep)
        if km.read(ep,1)==b'\x03':
            name=km.read(ep+0x1fc,16).split(b'\0')[0].decode(errors='replace').lower()
            if name in build['owned_process_names']:
                return dict(ep=ep,pid=km.d(ep+0x9c),CR3=km.d(ep+0x18),creation=km.read(ep+0x88,8).hex(),name=name)
        ep=km.d(ep+0xa0)-0xa0
    assert ep==first;return None

def capture(h,reader,base,owner,build,case,number):
    assert reader.nt.NtSuspendProcess(h)==0
    try:
        ram=reader.capture(h,base);actual=reader.value(h,base,'cr3','<I');system=active_system(ram,actual);km=Memory(ram,actual&~4095)
        p=next(p for p in system['processes'] if p['pid']==owner['pid'] and int(p['eprocess'],16)==owner['ep']);assert km.read(owner['ep']+0x88,8).hex()==owner['creation'];m=Memory(ram,km.d(owner['ep']+0x18));values=list(struct.unpack('<16I',m.read(build['phase_VA'],64)));ready=list(struct.unpack('<4I',m.read(build['ready_VA'],16)))
        assert ready[0]==build['readiness_magic'] and ready[3]==1 and ready[2]==values[1] and values[0]==0x66a0d00d and values[2]==owner['pid'] and m.read(values[4]+0x20,8)==struct.pack('<2I',values[2],values[3]);assert struct.pack('<2I',*values[5:7]).hex()==owner['creation']
        raw=m.read(build['rows_VA'],6144);rows=[dict(zip(build['fields'],struct.unpack_from('<32I',raw,128*i))) for i in range(48)]
        checks=[fnv(raw[i*128:i*128+124])==rows[i]['record_crc'] for i in range(48)];assert all(checks)
        images=[];pe=dependency('pefile').PE(build['executable'])
        for section in pe.sections:
            if section.Name.startswith((b'.text',b'.rdata')):
                expected=section.get_data()[:section.Misc_VirtualSize];live=m.read(pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress,len(expected));images.append(dict(section=section.Name.rstrip(b'\0').decode(),matches=live==expected,SHA256=hashlib.sha256(live).hexdigest()));assert live==expected
        dll_windows=[]
        for i,extra in enumerate(build['extra_files'][:2] if build.get('family','msvcrt')=='msvcrt' else []):
            dllbase=rows[0]['n'] if i==0 else rows[0]['mismatches'];dll=dependency('pefile').PE(extra['source']);image=dll.get_memory_mapped_image(ImageBase=dllbase)
            for api in [dict(name='helper',RVA=0x40dc),*build['public_APIs']]:
                rva=api['RVA'];expected=image[rva:rva+64];live=m.read(dllbase+rva,64);assert live==expected;dll_windows.append(dict(image=i,name=api['name'],VA=dllbase+rva,matches=True,SHA256=hashlib.sha256(live).hexdigest()))
        windows=[]
        for window in json.loads((R/'reports/performance-v66/boot-timer200/build.json').read_text())['kernel_live_windows']:
            actual=km.read(0x80400000+window['RVA'],len(bytes.fromhex(window['bytes'])));assert actual.hex()==window['bytes'];windows.append(dict(**window,matches=True))
        result=dict(number=number,phase=dict(values=values,CR3=owner['CR3'],EPROCESS=owner['ep'],process=p),ready=ready,rows=rows,images=images,private_DLL_live_windows=dll_windows,kernel_live_windows=windows,boot_timer_period=km.d(0x80476064),all_RAM_record_checksums_valid=all(checks),RAM_SHA256=hashlib.sha256(ram).hexdigest(),RAM_roundtrip_verified=True,stopped_only_after_work_checkpoint=True,source_payload_SHA256=build['exe_sha256'],emulator_SHA256=sha(reader.exe),system=system,observed_unix=time.time(),actual_CPU=dict(family='am386dx',hz=40000000,identity_source='Exact protected configuration and86Box5.2 executable; no physical hardware claim'))
        if build.get('family')=='reference-stress':
            result['baseline']=list(struct.unpack('<32I',m.read(build['baseline_VA'],128)));result['native_maintenance']=list(struct.unpack('<16I',m.read(build['maintenance_VA'],64)));diagnostic=m.read(build['diagnostic_VA'],256);assert fnv(diagnostic[:252])==struct.unpack_from('<I',diagnostic,252)[0];result['thread_and_file_diagnostics']=list(struct.unpack('<64I',diagnostic));stress=m.read(build['stress_rows_VA'],6144);result['stress_rows']=[dict(zip(build['fields'],struct.unpack_from('<32I',stress,128*i))) for i in range(48)];assert all(fnv(stress[i*128:i*128+124])==result['stress_rows'][i]['record_crc'] for i in range(48))
        for table in build.get('additional_record_tables',[]):
            count=table['count'];raw=m.read(table['VA'],count*128)
            records=[list(struct.unpack_from('<32I',raw,128*i)) for i in range(count)]
            assert all(fnv(raw[i*128:i*128+124])==records[i][31] for i in range(count))
            result[table['key']]=records
        if build.get('restored_system_windows'):
            result['restored_system_windows']=[]
            for spec in build['restored_system_windows']:
                dllbase=result[spec['table']][spec['row']][spec['column']]
                expected=bytes.fromhex(spec['bytes']);live=m.read(dllbase+spec['RVA'],len(expected))
                assert live==expected
                result['restored_system_windows'].append(dict(VA=dllbase+spec['RVA'],bytes=live.hex(),matches=True))
    finally:assert reader.nt.NtResumeProcess(h)==0
    path=case/f'checkpoint-{number}-RAM.gz'
    with path.open('xb') as f:f.write(gzip.compress(ram,compresslevel=1))
    assert gzip.decompress(path.read_bytes())==ram
    try:disk=inspect_disk(WORK/'disk.img')
    except (ValueError,AssertionError,OSError) as error:disk=dict(live_observation_incomplete=repr(error))
    result.update(RAM_archive_SHA256=sha(path),RAM_archive_bytes=path.stat().st_size,raw_disk=disk);(case/f'checkpoint-{number}.json').write_text(json.dumps(result,indent=2));print('V67_MSVCRT_CHECKPOINT',number,'phase',values[1],'failures',values[7],flush=True);return result

def main(number=1,attach=False,build_file=None):
    historical.SLOT=WORK;admit(160<<20);case=OUT/'original-boot'/f'run{number:02d}';case.mkdir(parents=True,exist_ok=attach);(case/('attached-driver-source.py' if attach else 'driver-source.py')).write_bytes(Path(__file__).read_bytes());build=json.loads(Path(build_file or OUT/'msvcrt/active-build.json').read_text());assert sha(build['executable'])==build['exe_sha256'];cfg=(WORK/'86box.cfg').read_text(encoding='utf-8-sig');assert 'cpu_family = am386dx' in cfg and 'cpu_speed = 40000000' in cfg and '.iso' not in cfg.lower()
    if attach:
        previous=json.loads((case/'plan.json').read_text());assert previous['disk_SHA256_before']==build['expected_disk_SHA256'];canonical=lambda s:'\n'.join(x for x in s.splitlines() if not x.strip().startswith('uuid ='));assert canonical(cfg)==canonical((BASE/'86box.cfg').read_text(encoding='utf-8-sig')),'Hardware configuration changed beyond emulator-generated UUID';before=previous['before_disk'];assert not (case/'result.json').exists()
    else:
        (case/'build.json').write_text(json.dumps(build,indent=2));assert sha(WORK/'disk.img')==build['expected_disk_SHA256'];before=historical.state_disk();assert qualify(WORK/'disk.img')['status']=='PASS_REFERENCE_GATES'
    quiet=case/'measurement-quiet.json';quiet.write_text(json.dumps(dict(quiet=False)));plan=dict(experiment='MSVCRT public_controlfp_and_control87',before_disk=before,slot=str(WORK),disk_SHA256_before=build['expected_disk_SHA256'],required_checkpoints=[1,2,3,4,5,6],observer_only=True,quiet_measurement_file=str(quiet),WIN32K_repair_reference=str(R/'reports/performance-v66/original-boot/win32k-length-repair.json'),config_SHA256=sha(WORK/'86box.cfg'),no_large_capture_inside_timing=True)
    if not attach:(case/'plan.json').write_text(json.dumps(plan,indent=2))
    resources=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None;began=time.monotonic()
    if attach:
        target_pid=json.loads((case/'owner.json').read_text())['pid'];db=resources.connect()
        try:matches=[r for r in db.execute('SELECT id,owner,worker,extras,tokens,ram FROM leases').fetchall() if target_pid in [r[1],r[2],*json.loads(r[3])]]
        finally:db.close()
        assert len(matches)<=1,'Ambiguous resource reservation for this VM'
        if matches:
            lease=matches[0][0]
            from host_resources import bind
            bind(resources.path,lease,extra=__import__('os').getpid());(case/'resource-handoff.json').write_text(json.dumps(dict(lease=lease,VM_pid=target_pid,reused_existing_reservation=True,no_second_VM_or_resource_charge=True),indent=2))
    while lease is None and time.monotonic()-began<120:
        lease=resources.acquire(tokens=1,ram_mb=512)
        if lease is None:time.sleep(5)
    assert lease is not None,'Resource wait; not Windows failure';k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True)
    for name,args,restype in [('CreateProcessW',[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(private.STARTUPINFO),C.POINTER(private.PROCESSINFO)],W.BOOL),('WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD),('CloseHandle',[W.HANDLE],W.BOOL),('GetExitCodeProcess',[W.HANDLE,C.POINTER(W.DWORD)],W.BOOL)]:f=getattr(k,name);f.argtypes=args;f.restype=restype
    u.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];u.CreateDesktopW.restype=W.HANDLE;u.CloseDesktop.argtypes=[W.HANDLE];pi=private.PROCESSINFO();desktop=None;logs=[];children=[];reader=HistoricalReader();result=dict(status='PENDING',checkpoints=[],native_shutdown=False,forced_owned_close=False)
    try:
        if attach:
            previous_owner=json.loads((case/'owner.json').read_text());assert previous_owner['slot']==str(WORK) and previous_owner['executable']==str(reader.exe);name=previous_owner['desktop'];u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE;desktop=u.OpenDesktopW(name,0,False,0xc7);assert desktop;k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;pi.hProcess=k.OpenProcess(0x100c10,False,previous_owner['pid']);pi.dwProcessId=previous_owner['pid'];assert pi.hProcess and k.WaitForSingleObject(pi.hProcess,0)==258
            k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];buffer=C.create_unicode_buffer(32768);size=W.DWORD(len(buffer));assert k.QueryFullProcessImageNameW(pi.hProcess,0,buffer,C.byref(size)) and Path(buffer.value).resolve()==reader.exe.resolve();(case/'attachment.json').write_text(json.dumps(dict(VM_pid=pi.dwProcessId,new_VM_launched=False,source_reference_not_attached=True,observer_source_SHA256=sha(Path(__file__)),unix=time.time()),indent=2))
        else:
            name='W2KV67MSVCRT'+uuid.uuid4().hex;desktop=u.CreateDesktopW(name,None,None,0,0xc7,None);assert desktop;si=private.STARTUPINFO();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+name;si.dwFlags=1;si.wShowWindow=0;args=[str(reader.exe),'--noconfirm','-P',str(WORK),'-R',str(historical.rec.NT4/'emulator52/roms'),'-L',str(case/'86box.log')];command=C.create_unicode_buffer(subprocess.list2cmdline(args));assert k.CreateProcessW(str(reader.exe),command,None,None,False,0x08000000,None,str(reader.exe.parent),C.byref(si),C.byref(pi));k.CloseHandle(pi.hThread)
        from host_resources import bind
        bind(resources.path,lease,extra=pi.dwProcessId)
        if not attach:(case/'owner.json').write_text(json.dumps(dict(pid=pi.dwProcessId,desktop=name,executable=str(reader.exe),slot=str(WORK)),indent=2))
        print('V67_EXISTING_VM_ATTACHED' if attach else 'V67_HISTORICAL_VM_STARTED',pi.dwProcessId,flush=True)
        module_attempts=[]
        for attempt in range(120):
            assert k.WaitForSingleObject(pi.hProcess,0)==258,'Emulator exited during initialization'
            try:
                base=reader.base(pi.hProcess);regions=[r for r in probe.regions(pi.hProcess) if r.Type==0x20000 and r.Protect==4 and (32<<20)<=r.RegionSize<=(32<<20)+4096]
                if len(regions)==1:pointer=regions[0].BaseAddress;break
                module_attempts.append(dict(attempt=attempt,RAM_candidates=len(regions)))
            except (AssertionError,OSError) as error:module_attempts.append(dict(attempt=attempt,error=repr(error)))
            time.sleep(1)
        else:raise RuntimeError('Module/RAM initialization did not complete')
        (case/'module-initialization.json').write_text(json.dumps(module_attempts,indent=2))
        for mode in ['inspect','watch']:
            f=(case/f'{mode}-host-log.txt').open('w');logs.append(f);children.append(subprocess.Popen([sys.executable,'-u',str(R/'observe_video_v67.py'),mode,str(number)],stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000))
        owner=None;seen=set();last_notice=0;last_find=0;next_expected=0;coverage_misses=[]
        existing=sorted((p for p in case.glob('checkpoint-*.json') if p.stem.split('-')[-1].isdigit()),key=lambda p:int(p.stem.split('-')[-1]))
        for path in existing:
            saved=json.loads(path.read_text());values=saved['phase']['values'];seen.add((struct.pack('<2I',*values[5:7]).hex(),saved['ready'][1]));result['checkpoints'].append(saved['number']);index=build['expected_phases'].index(values[1],next_expected);coverage_misses.extend(build['expected_phases'][next_expected:index]);next_expected=index+1
        while time.monotonic()-began<build['wall_budget_seconds']:
            assert k.WaitForSingleObject(pi.hProcess,0)==258,'VM exited before native certificate'
            cpu=probe.read(pi.hProcess,base+0x419d0c0,432);pc=(struct.unpack_from('<I',cpu,68)[0]+struct.unpack_from('<I',cpu,252)[0])&0xffffffff;cr0=struct.unpack_from('<I',cpu,396)[0]
            if not cr0&0x80000000:owner=None
            if cr0&0x80000000:
                if owner is None and time.monotonic()-last_find>3:
                    last_find=time.monotonic()
                    try:
                        owner=find_owner(pi.hProcess,pointer,reader.value(pi.hProcess,base,'cr3','<I'),build)
                        if owner:quiet.write_text(json.dumps(dict(quiet=build.get('has_timed_work',True),reason='Consumer acquired before measurement; suppress all video snapshots until final API checkpoint')))
                    except (ValueError,AssertionError,OSError):owner=None
                if owner:
                    try:
                        m=LiveMemory(pi.hProcess,pointer,owner['CR3']);ready=struct.unpack('<4I',m.read(build['ready_VA'],16));key=(owner['creation'],ready[1])
                        if ready[0]==build['readiness_magic'] and ready[3]==1 and key not in seen:
                            if ready[2] not in build['expected_phases'][next_expected:]:
                                seen.add(key);(case/'unexpected-consumer-phase.json').write_text(json.dumps(dict(phase=ready[2],ready=list(ready),owner=owner),indent=2));raise RuntimeError('Consumer published an error or invalid phase; no repeated RAM captures')
                            phase=ready[2];quiet.write_text(json.dumps(dict(quiet=build.get('has_timed_work',True) and phase in [2,6],phase=phase,unix=time.time())));receipt=capture(pi.hProcess,reader,base,owner,build,case,len(result['checkpoints'])+1);index=build['expected_phases'].index(phase,next_expected);coverage_misses.extend(build['expected_phases'][next_expected:index]);next_expected=index+1;seen.add(key);result['checkpoints'].append(receipt['number']);result['coverage_misses']=coverage_misses;plan['required_checkpoints']=list(result['checkpoints']);(case/'current-checkpoint-coverage.json').write_text(json.dumps(dict(phases_complete=not coverage_misses,missing=coverage_misses,observed_count=len(result['checkpoints'])),indent=2));result['consumer_failures']=receipt['phase']['values'][7]
                            if not build.get('diagnostic_continue_on_error',False):assert receipt['phase']['values'][7]==0,'Actual consumer failure recorded'
                    except (ValueError,StopIteration) as error:owner=None;print('V67_NONRESIDENT_SAMPLE',repr(error),flush=True)
            if (next_expected==len(build['expected_phases']) or build.get('diagnostic_continue_on_error',False) and result.get('consumer_failures')) and pc==0x80066b8d and not cpu[401]&2:
                import qualify_safe_native_stop_v66 as native
                (case/'plan-before-final-coverage.json').write_bytes((case/'plan.json').read_bytes());(case/'plan.json').write_text(json.dumps(plan,indent=2))
                native.ROOT=OUT/'original-boot';native.main(number,R/'reports/performance-v66/original-boot/run06/watch-1796571681.VRAM.gz',allow_workload_errors=build.get('diagnostic_continue_on_error',False));complete=next_expected==len(build['expected_phases']) and not coverage_misses and not result.get('consumer_failures');result.update(status='COMPLETED_NATIVE_SHUTDOWN' if complete else 'DIAGNOSTIC_FAILURE_NATIVE_SHUTDOWN',native_shutdown=True,all_expected_phases_observed=next_expected==len(build['expected_phases']) and not coverage_misses);break
            if time.monotonic()-last_notice>60:
                r=sample('MSVCRT VM running');assert r['free_bytes']>=RESERVE;print('V67_RUNNING',round(time.monotonic()-began),'checkpoints',result['checkpoints'],'owner',owner and owner['pid'],'free_GB',round(r['free_bytes']/1e9,2),flush=True);last_notice=time.monotonic()
            time.sleep(1)
        else:raise RuntimeError('Bounded campaign incomplete; no performance admission')
    except BaseException as error:
        result.update(status='INCOMPLETE',error=repr(error));raise
    finally:
        quiet.write_text(json.dumps(dict(quiet=False)))
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:
                try:result['diagnostic_host_close']=graceful_close(desktop,pi.dwProcessId,pi.hProcess,k)
                except (AssertionError,OSError) as cleanup:result['cleanup_error']=repr(cleanup)
            k.CloseHandle(pi.hProcess)
        if desktop:u.CloseDesktop(desktop)
        resources.release(lease);resources.close();result['elapsed_host_seconds']=time.monotonic()-began;(case/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
        for child in children:
            try:child.wait(timeout=10)
            except subprocess.TimeoutExpired:pass
        for f in logs:f.close()

if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 1,'--attach' in sys.argv,sys.argv[sys.argv.index('--build')+1] if '--build' in sys.argv else None)
