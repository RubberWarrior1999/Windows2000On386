"""One reused VM; snapshots only at published end-of-work checkpoints."""
import ctypes as C
from ctypes import wintypes as W
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from perf_storage_v59 import R,OUT as STORE,sha,verify_manifest
from reset_private_slot_v66 import SLOT
from storage_budget_v66 import OUT,admit,sample
from observer_callers_reader_perf_v64 import Reader
import observer_reader_perf_v63 as host_reader
from perf_storage_objects_v59 import Memory
from io_patterns_v66 import inspect_disk,fnv
from run_persistence_v60 import binaries
import recover_windows_v57x as rec
import boot_86box_private_v14 as private
from boot_profiles_v58 import Host

CASE=OUT/'io-diagnostic/run01'


def snapshot(handle,reader,build,number):
    admit(40<<20,'large')
    assert reader.nt.NtSuspendProcess(handle)==0
    try:
        ram,counters=reader.capture(handle);system=rec.summary(ram)
        kernel=Memory(ram,int(system['CR3'],16));phase=None;memory=None
        for process in system['processes']:
            if process['name'].lower() not in build.get('owned_process_names',['b43probe.exe']):continue
            ep=int(process['eprocess'],16);cr3=kernel.d(ep+0x18);candidate=Memory(ram,cr3)
            try:
                values=list(struct.unpack('<16I',candidate.read(build['phase_VA'],64)))
                assert values[0]==0x66a0d00d and values[2]==process['pid']
                assert candidate.read(values[4]+0x20,8)==struct.pack('<2I',values[2],values[3])
                phase=dict(values=values,CR3=cr3,EPROCESS=ep,process=process);memory=candidate;break
            except (ValueError,AssertionError):continue
        assert phase,'Published checkpoint lacks an owned process marker'
        raw=memory.read(build['rows_VA'],48*128)
        words=[struct.unpack_from('<32I',raw,128*i) for i in range(48)]
        rows=[dict(zip(build['fields'],values)) for values in words]
        for i,row in enumerate(rows):row['RAM_record_checksum_valid']=fnv(raw[i*128:i*128+124])==row['record_crc']
        image=[]
        from portable_arithmetic_proofs_v56 import dependency
        pe=dependency('pefile').PE(str(build['executable']))
        for section in pe.sections:
            if section.Name.startswith((b'.text',b'.rdata')):
                expected=section.get_data()[:section.Misc_VirtualSize]
                try:live=memory.read(pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress,len(expected));image.append(dict(section=section.Name.rstrip(b'\0').decode(),matches=live==expected,SHA256=hashlib.sha256(live).hexdigest()))
                except Exception as error:image.append(dict(section=section.Name.rstrip(b'\0').decode(),error=repr(error),matches=False))
        extra_windows=[]
        for window in build.get('additional_live_windows',[]):
            expected=bytes.fromhex(window['phase_bytes'][str(phase['values'][1])])
            try:
                live=memory.read(window['VA'],len(expected))
                extra_windows.append(dict(name=window['name'],VA=window['VA'],expected=expected.hex(),actual=live.hex(),matches=live==expected))
            except Exception as error:extra_windows.append(dict(name=window['name'],matches=False,error=repr(error)))
        extra_records=[]
        for description in build.get('additional_records',[]):
            payload=memory.read(description['VA'],description['DWORDs']*4)
            values=list(struct.unpack('<'+'I'*description['DWORDs'],payload))
            extra_records.append(dict(name=description['name'],VA=description['VA'],values=values,
                magic_valid=values[0]==description['magic'],checksum_valid=fnv(payload[:description['FNV_body_bytes']])==values[-1]))
        output=CASE/f'checkpoint-{number:02d}-RAM.gz'
        with gzip.open(output,'xb',compresslevel=1) as archive:archive.write(ram)
        assert hashlib.sha256(gzip.decompress(output.read_bytes())).digest()==hashlib.sha256(ram).digest()
        try:disk=inspect_disk(SLOT/'disk.img')
        except Exception as error:disk=dict(error=repr(error),live_host_raw_access_qualified=False)
        receipt=dict(number=number,phase=phase,rows=rows,images=image,
            all_RAM_record_checksums_valid=all(x['RAM_record_checksum_valid'] for x in rows),
            RAM_SHA256=hashlib.sha256(ram).hexdigest(),RAM_archive_SHA256=sha(output),RAM_archive_bytes=output.stat().st_size,
            RAM_roundtrip_verified=True,raw_RAM_duplicate_created=False,
            raw_disk=disk,actual_CPU=counters['actual_CPU'],stopped_only_after_work_checkpoint=True,
            additional_live_windows=extra_windows,additional_records=extra_records,profile_target_groups=[g['targets'] for g in counters['groups']],
            system=system,source_payload_SHA256=build['exe_sha256'],production_promoted=False)
        (CASE/f'checkpoint-{number:02d}.json').write_text(json.dumps(receipt,indent=2))
        print('V66_IO_CHECKPOINT',number,'phase',phase['values'][1],
            'RAM records',receipt['all_RAM_record_checksums_valid'],'raw exact',disk.get('all_expected_files_exact'),flush=True)
        return receipt
    finally:assert reader.nt.NtResumeProcess(handle)==0


def graceful_close(desktop,pid,handle,k):
    user=C.WinDLL('user32',use_last_error=True);windows=[]
    callback_type=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
    user.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)]
    user.GetWindowTextW.argtypes=[W.HWND,W.LPWSTR,C.c_int]
    user.EnumDesktopWindows.argtypes=[W.HANDLE,callback_type,W.LPARAM]
    user.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM]
    def visit(window,param):
        owner=W.DWORD();user.GetWindowThreadProcessId(window,C.byref(owner))
        if owner.value==pid:
            title=C.create_unicode_buffer(1024);user.GetWindowTextW(window,title,1024)
            if ' - 86box ' in title.value.lower():windows.append(dict(handle=int(window),title=title.value))
        return True
    callback=callback_type(visit);assert user.EnumDesktopWindows(desktop,callback,0)
    assert windows,'No owned emulator main window on the private desktop'
    for window in windows:assert user.PostMessageW(window['handle'],0x10,0,0)
    for _ in range(6):
        if k.WaitForSingleObject(handle,5000)==0:
            code=W.DWORD();assert k.GetExitCodeProcess(handle,C.byref(code))
            return dict(request='WM_CLOSE on exact owned hidden desktop windows',windows=windows,
                        process_exited=True,exit_code=code.value,forced=False,Windows_clean_shutdown=False)
    return dict(windows=windows,process_exited=False,forced=False,Windows_clean_shutdown=False)


def main():
    global CASE
    experiment='io-diagnostic'
    if '--experiment' in sys.argv:
        experiment=sys.argv[sys.argv.index('--experiment')+1]
        assert experiment in ['io-diagnostic','persistence-diagnostic-r2','msvcrt-integration-r2','io-persistence-r3','msvcrt-integration-r3','io-persistence-r4','io-persistence-r5','io-persistence-r6','io-persistence-r7','msvcrt-integration-r4','msvcrt-integration-r5','msvcrt-integration-r6','crypto-api',*['cpu-smoke-'+p for p in ['dx2','dx4','am5x86-133','am5x86-160']]]
    if '--run' in sys.argv:
        number=int(sys.argv[sys.argv.index('--run')+1]);assert 1<=number<=9
        CASE=OUT/f'{experiment}/run{number:02d}'
    cpu_smoke=experiment.startswith('cpu-smoke-')
    cold_resume='--resume-cold' in sys.argv
    if cold_resume:assert experiment=='io-persistence-r7' and CASE.name=='run02'
    admit((160 if cpu_smoke else 96)<<20,'large');assert json.loads((OUT/'private-slot-reset.json').read_text())['status']=='RESET_VERIFIED'
    CASE.mkdir(exist_ok=False);(CASE/'driver-source.py').write_text(Path(__file__).read_text());build=json.loads((CASE.parent/'build.json').read_text())
    assert sha(Path(build['executable']))==build['exe_sha256']
    resources=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    started=time.monotonic()
    while lease is None and time.monotonic()-started<120:
        lease=resources.acquire(tokens=1,ram_mb=768 if cpu_smoke else 512)
        if lease is None:time.sleep(5)
    if lease is None:
        (CASE/'result.json').write_text(json.dumps(dict(status='RESOURCE_WAIT_NOT_BOOT_FAILURE')));resources.close();return
    user=C.WinDLL('user32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE]
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(private.STARTUPINFO),C.POINTER(private.PROCESSINFO)];k.CreateProcessW.restype=W.BOOL
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.CloseHandle.argtypes=[W.HANDLE];k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
    k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
    desktop=None;pi=private.PROCESSINFO();checkpoints=[];close=None
    try:
        if experiment=='msvcrt-integration-r6':
            baseline=json.loads((OUT/'io-persistence-r7/run02/result.json').read_text())
            assert baseline['post_close_disk']['all_expected_files_exact'] and baseline['no_guest_payload_or_data_rewritten_by_host']
            assert sha(SLOT/'disk.img')==verify_manifest(STORE/'v66-io-persistence-r7-disk-CAS.json')
        if experiment in ['msvcrt-integration-r4','msvcrt-integration-r5']:
            baseline=json.loads((OUT/'io-persistence-r6/run01/result.json').read_text())
            assert baseline['clean_Windows_restart_observed'] and baseline['post_close_disk']['all_expected_files_exact']
            audit=json.loads((OUT/'io-persistence-r6/run01/durability-analysis.json').read_text())
            assert audit['filesystem_data_and_hives_integrity_passed'] and audit['all48_persisted_without_host_rewrite']
            # Private functional and cost experiments may proceed with the final
            # native clean-stop gate explicitly open. Their own admission still
            # requires a clean native stop; this is not a stability promotion.
            assert sha(SLOT/'disk.img')==verify_manifest(STORE/'v66-io-persistence-r6-disk-CAS.json'),'Preserve the exact clean reference before private DLL activation'
        if experiment=='io-persistence-r6':
            boot=json.loads((OUT/'private-noguiboot.json').read_text());assert sha(SLOT/'disk.img')==boot['after_disk_SHA256'] and boot['all48_data_files_unchanged']
        if experiment=='io-persistence-r7':
            parent='v66-io-r7-warm-bios' if cold_resume else 'v66-msvcrt-r5-run01'
            assert sha(SLOT/'disk.img')==verify_manifest(STORE/(parent+'-disk-CAS.json'))
        if experiment=='crypto-api':
            assert sha(SLOT/'disk.img')==verify_manifest(STORE/'v66-msvcrt-r5-run01-disk-CAS.json')
            assert json.loads((OUT/'io-persistence-r6/run01/durability-analysis.json').read_text())['status']=='PASS_PRIVATE_STORAGE_DURABILITY_AND_NATIVE_CLEAN_SHUTDOWN'
        if experiment=='io-persistence-r5':
            hal=json.loads((OUT/'private-named-hal.json').read_text());assert sha(SLOT/'disk.img')==hal['after_disk_SHA256'] and hal['no_test_data_file_rewritten']
        if cpu_smoke:
            profile=build['cpu_profile'];previous={'dx2':('v66-crypto-api' if (STORE/'v66-crypto-api-disk-CAS.json').exists() else 'v66-msvcrt-r5-run01'),'dx4':'v66-cpu-dx2','am5x86-133':'v66-cpu-dx4','am5x86-160':'v66-cpu-am5x86-133'}[profile]
            assert sha(SLOT/'disk.img')==verify_manifest(STORE/(previous+'-disk-CAS.json')),'Archive exact previous CPU/campaign evidence before reuse'
            from configure_cpu_smoke_v66 import configure
            configure(SLOT,profile,CASE)
        if experiment=='io-diagnostic' and CASE.name=='run03':
            repair=json.loads((OUT/'private-crosslink-repair-03.json').read_text())
            assert repair['mode']=='csc-only' and repair['all_logical_file_SHA256_equal'] and sha(SLOT/'disk.img')==repair['after_SHA256']
        if experiment in ['io-persistence-r3','io-persistence-r4']:
            repair=json.loads((OUT/'private-crosslink-repair-04.json').read_text())
            assert repair['mode']=='all' and repair['directory_and_file_crosslinks_after']==0 and repair['all_logical_file_SHA256_equal'] and sha(SLOT/'disk.img')==repair['after_SHA256']
        if experiment=='persistence-diagnostic-r2':
            manifest=STORE/'v66-io-run02-disk-CAS.json'
            assert sha(SLOT/'disk.img')==verify_manifest(manifest),'Archive exact previous evidence before private-slot mutation'
        if cpu_smoke or experiment in ['msvcrt-integration-r2','msvcrt-integration-r3','msvcrt-integration-r4','msvcrt-integration-r5','msvcrt-integration-r6','io-persistence-r3','io-persistence-r4','io-persistence-r5','io-persistence-r6','io-persistence-r7','crypto-api']:
            named=json.loads((OUT/('private-named-kernel.json' if experiment=='msvcrt-integration-r2' else 'private-named-kernel-04.json')).read_text());fs=rec.FAT16(SLOT/'disk.img')
            try:assert hashlib.sha256(fs.content(named['kernel_path'])).hexdigest()==named['kernel_SHA256']
            finally:fs.close()
        config=SLOT/'86box.cfg';cfg=config.read_text(encoding='utf-8-sig')
        assert ('mem_size = 131072' in cfg if cpu_smoke else 'mem_size = 32768' in cfg and 'cpu_family = am386dx' in cfg) and '.iso' not in cfg.lower()
        if 'time_sync' not in cfg:cfg=cfg.replace('[Machine]\n','[Machine]\ntime_sync = disabled\n')
        assert 'time_sync = disabled' in cfg;config.write_text(cfg)
        before=binaries(SLOT/'disk.img');(CASE/'before-binaries.json').write_text(json.dumps(before,indent=2));fs=rec.FAT16(SLOT/'disk.img')
        try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
        finally:fs.close()
        clock=json.loads((R/'reports/performance-v63/PIT-calibration-current.json').read_text());clockpath=Path(clock['path']);assert sha(clockpath/'build.json')==clock['build_SHA256']
        startup_payload=build.get('startup_payload',dict(path=build['executable'],SHA256=build['exe_sha256']))
        assert sha(Path(startup_payload['path']))==startup_payload['SHA256']
        if cold_resume:
            fs=rec.FAT16(SLOT/'disk.img')
            try:assert hashlib.sha256(fs.content(startup)).hexdigest()==build['exe_sha256']
            finally:fs.close()
            changes=[]
        else:changes=[rec.install(SLOT/'disk.img',startup,Path(startup_payload['path']).read_bytes()),
            rec.install(SLOT/'disk.img','/V63PIT.SYS',(clockpath/'V63PIT.SYS').read_bytes()),
            rec.install(SLOT/'disk.img','/B66PIT.EXE',(clockpath/'pit-client.exe').read_bytes())]
        for extra in build.get('extra_files',[]):
            source=Path(extra['source']);assert sha(source)==extra['SHA256'] and source.stat().st_size<1<<20
            assert extra['path'] in ['/B66ORIG.DLL','/B66PATCH.DLL','/B66MSVC.EXE']
            changes.append(rec.install(SLOT/'disk.img',extra['path'],source.read_bytes()))
        if cpu_smoke:
            from run_contracts_perf_v65_r2 import WideReader
            reader=WideReader()
        else:reader=Reader()
        app=R.parent/'86box-eisa-master-local/app';deps=R.parent/'86box-ezra-local/deps/ucrt64/bin'
        os.environ['PATH']=str(app)+';'+str(deps)+';'+os.environ['PATH'];os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(app/'plugins/platforms')
        targets=CASE/'targets.txt';targets.write_text(f"{build['ready_PC']:x} 0 0 {build['ready_bytes']}\n"+''.join(
            f"{t['VA']:x} 0 {t['id']} {t['bytes']}\n" for t in build.get('profile_targets',[])))
        os.environ['W2K_PROFILE_V63_CFG']=str(targets);os.environ['W2K_UD63_PHASE']=format(build['phase_VA'],'x')
        os.environ['W2K_UD63_OUTPUT']=str(CASE/'unused-UD-output')
        (CASE/'plan.json').write_text(json.dumps(dict(slot=str(SLOT),new_RAW_created=False,
            source_checkpoint_SHA256=json.loads((OUT/'private-slot-reset.json').read_text())['source_SHA256'],
            changes=changes,config_SHA256=sha(config),payload_SHA256=build['exe_sha256'],emulator_SHA256=sha(reader.exe),
            startup_payload_SHA256=startup_payload['SHA256'],owned_process_names=build.get('owned_process_names',['b43probe.exe']),
            one_VM=True,private_desktop=True,large_captures_inside_work_loop=False,system_DLLs_modified=False),indent=2))
        desktop_name='W2KV66IO'+str(os.getpid());desktop=user.CreateDesktopW(desktop_name,None,None,0,0xc7,None);assert desktop,C.get_last_error()
        si=private.STARTUPINFO();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+desktop_name;si.dwFlags=1;si.wShowWindow=0
        args=[str(reader.exe),'--noconfirm','-P',str(SLOT),'-R',str(rec.NT4/'emulator52/roms'),'-L',str(CASE/'86box.log')]
        command=C.create_unicode_buffer(subprocess.list2cmdline(args));assert k.CreateProcessW(str(reader.exe),command,None,None,False,0x08000000,None,str(app),C.byref(si),C.byref(pi)),C.get_last_error();k.CloseHandle(pi.hThread)
        from host_resources import bind
        bind(resources.path,lease,extra=pi.dwProcessId)
        (CASE/'owner.json').write_text(json.dumps(dict(pid=pi.dwProcessId,desktop=desktop_name,executable=str(reader.exe),slot=str(SLOT)),indent=2))
        base=None;module_attempts=[]
        for attempt in range(30):
            try:base=reader.base(pi.hProcess);break
            except (AssertionError,OSError) as error:
                module_attempts.append(dict(attempt=attempt,error=repr(error)))
                assert k.WaitForSingleObject(pi.hProcess,1000)==258,'Owned emulator exited during module initialization'
        (CASE/'module-initialization.json').write_text(json.dumps(module_attempts,indent=2))
        assert base is not None,'Exact emulator module list never initialized'
        last_notice=time.monotonic();previous_hits=0;previous_signature=()
        deadline=time.monotonic()+3600
        while time.monotonic()<deadline:
            assert k.WaitForSingleObject(pi.hProcess,2000)==258,'Owned emulator exited before both checkpoints'
            hits=0;signature=[]
            for group in reader.groups:
                address=base+group['nt4_p32_count'];count=struct.unpack('<I',host_reader.probe.read(pi.hProcess,address,4))[0]
                if not count:continue
                assert count==1+len(build.get('profile_targets',[]))
                row=host_reader.probe.read(pi.hProcess,base+group['nt4_p32_targets'],120)
                assert struct.unpack_from('<I',row,0)[0]==build['ready_PC']
                group_hits=struct.unpack_from('<Q',row,88)[0];signature.append(group_hits);hits=max(hits,group_hits)
            signature=tuple(signature)
            if not hits:previous_signature=signature
            if hits and signature!=previous_signature:
                receipt=snapshot(pi.hProcess,reader,build,len(checkpoints)+1);checkpoints.append(receipt);previous_hits=hits;previous_signature=signature
                if receipt['phase']['values'][1]==3:break
            if time.monotonic()-last_notice>=60:
                print('V66_IO_RUNNING checkpoint_hits',hits,'free_GB',round(sample('VM running')['free_GB_decimal'],2),flush=True);last_notice=time.monotonic()
        if len(checkpoints)<(1 if cpu_smoke or cold_resume else 2):raise RuntimeError('IO_WORKLOAD_CHECKPOINT_TIMEOUT')
        native_shutdown=None
        if build.get('final_native_shutdown_required'):
            from observe_native_shutdown_v66 import wait_native_shutdown
            native_shutdown=wait_native_shutdown(pi.hProcess,reader,CASE,k)
        if k.WaitForSingleObject(pi.hProcess,0)==0:
            close=dict(request='Native poweroff already exited emulator',process_exited=True,forced=False,Windows_clean_shutdown=bool(native_shutdown and native_shutdown['observed']))
        else:close=graceful_close(desktop,pi.dwProcessId,pi.hProcess,k)
        if not close['process_exited']:raise RuntimeError('GRACEFUL_EMULATOR_CLOSE_TIMEOUT')
        after=binaries(SLOT/'disk.img');disk=inspect_disk(SLOT/'disk.img')
        result=dict(status='COMPLETED_DIAGNOSTIC',checkpoints=[x['number'] for x in checkpoints],close=close,post_close_disk=disk,
            binary_drift=[p for p in set(before)|set(after) if before.get(p)!=after.get(p)],
            Windows_clean_shutdown_certified=False,storage_stability_certified=False,
            elapsed_host_seconds=time.monotonic()-started,source_payload_SHA256=build['exe_sha256'],new_RAW_created=False)
        if native_shutdown:
            result['native_shutdown']=native_shutdown;result['Windows_clean_shutdown_certified']=native_shutdown['observed']
        if experiment in ['io-persistence-r4','io-persistence-r5','io-persistence-r6','io-persistence-r7']:
            result['clean_Windows_restart_observed']=len(checkpoints)==2 and [x['phase']['values'][1] for x in checkpoints]==[2,3] and checkpoints[-1]['phase']['values'][15]==1 and checkpoints[0]['phase']['values'][5:7]!=checkpoints[-1]['phase']['values'][5:7]
            if cold_resume:result['cold_continuation_of']='io-persistence-r7/run01';result['no_guest_payload_or_data_rewritten_by_host']=not changes
        if cpu_smoke:
            result['CPU_smoke_profile']=build['cpu_profile'];result['actual_CPU']=checkpoints[-1]['actual_CPU']
            result['CPU_matches']=all(result['actual_CPU'][key]==value for key,value in build['expected_CPU'].items())
            result['no_CPU_performance_result']=True;result['RAM_bytes']=128<<20
        if experiment in ['msvcrt-integration-r2','msvcrt-integration-r3','msvcrt-integration-r4','msvcrt-integration-r5','msvcrt-integration-r6','crypto-api']:
            result['clean_Windows_restart_observed']=len(checkpoints)==4 and [x['phase']['values'][1] for x in checkpoints]==[2,4,2,3] and checkpoints[-1]['phase']['values'][15]==1 and checkpoints[0]['phase']['values'][5:7]!=checkpoints[-1]['phase']['values'][5:7]
            result['private_helper_failures']=[x['phase']['values'][7] for x in checkpoints]
            fs=rec.FAT16(SLOT/'disk.img')
            try:result['named_kernel_SHA256_after']=hashlib.sha256(fs.content(named['kernel_path'])).hexdigest()
            finally:fs.close()
        (CASE/'result.json').write_text(json.dumps(result,indent=2));print('V66_IO_COMPLETE post_close_exact',disk['all_expected_files_exact'],flush=True)
    except BaseException as error:
        (CASE/'harness-error.json').write_text(json.dumps(dict(error=repr(error),close=close,checkpoints=len(checkpoints),Windows_failure_claimed=False),indent=2));raise
    finally:
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:k.TerminateProcess(pi.hProcess,0);k.WaitForSingleObject(pi.hProcess,5000)
            k.CloseHandle(pi.hProcess)
        if desktop:user.CloseDesktop(desktop)
        resources.release(lease);resources.close();sample('IO VM stopped')


if __name__=='__main__':main()
