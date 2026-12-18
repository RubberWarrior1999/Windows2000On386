"""Private, untimed Windows profiling pilot; never attaches protected media."""
import ctypes as C
from ctypes import wintypes as W
import json,os,struct,subprocess,time
from pathlib import Path
from perf_storage_v59 import R,OUT as STORE,sha,pack,compress_trace
from cleanup_media_perf_v62 import recover
from run_persistence_v60 import binaries
from observer_reader_perf_v63 import Reader
from perf_storage_objects_v59 import Memory
from portable_arithmetic_proofs_v56 import dependency
import recover_windows_v57x as rec
import boot_86box_private_v14 as private
OUT=R/'reports/performance-v63/profile-workload'
CASE=STORE/'windows/v63-profile-b1'

def targets():
    pe=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'));pe.relocate_image(0x80400000)
    m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());rows=[]
    def add(module,base,rva,kind,data,lifetime='permanent'):
        rows.append(dict(id=len(rows),module=module,base=base,RVA=rva,pc=base+rva,kind=kind,bytes=data[:32].hex(),lifetime=lifetime))
    for p in m['direct_privileged_backend']['selected']:
        site=p['rva'];helper=p['thunk_rva'];size=p.get('patch_size',p['window_size'])
        add('ntoskrnl.exe',0x80400000,site,'selected_branch',b'\xe9'+struct.pack('<I',(helper-site-5)&0xffffffff)+b'\x90'*(size-5))
        add('ntoskrnl.exe',0x80400000,site,'original_disk_encoding',pe.get_data(site,size))
        add('ntoskrnl.exe',0x80400000,helper,'helper_entry',pe.get_data(helper,min(32,len(bytes.fromhex(p['thunk_bytes'])))))
    for module,base,rv,n,kind,life in [('kernel32.dll',0x7c570000,0x36371,8,'candidate','permanent'),('ntdll.dll',0x77f80000,0x1608e,16,'export_entry','permanent'),('ntdll.dll',0x77f80000,0x160a0,3,'candidate','permanent'),('hal.dll',0x80062000,0x14226,13,'candidate','discardable_INIT'),('hal.dll',0x80062000,0x143a6,12,'candidate','discardable_INIT')]:
        image=dependency('pefile').PE(str(R/'reports/performance-v62/active'/module));image.relocate_image(base);add(module,base,rv,kind,image.get_data(rv,n),life)
    (OUT/'targets.json').write_text(json.dumps(rows,indent=2));(OUT/'targets.txt').write_text(''.join(f"{x['pc']:x} 0 {x['id']} {x['bytes']}\n" for x in rows))

def marker(ram,result):
    if not result.get('kernel_present'):return None
    k=Memory(ram,int(result['CR3'],16))
    for proc in result['processes']:
        if proc['name'].lower()!='b43probe.exe':continue
        try:
            ep=int(proc['eprocess'],16);assert k.d(ep+0x9c)==proc['pid'];cr3=k.d(ep+0x18);mem=Memory(ram,cr3)
            values=struct.unpack('<8I',mem.read(0x403000,32))
            assert values[0]==0x43a0d00d and values[2]==proc['pid'] and mem.read(0x400000,2)==b'MZ'
            assert mem.d(values[4]+0x20)==values[2] and mem.d(values[4]+0x24)==values[3]
            return dict(values=list(values),CR3=cr3,EPROCESS=ep,TEB=values[4],process=proc)
        except (ValueError,AssertionError,struct.error):continue
    return None

def run():
    assert json.loads((R/'reports/performance-v63/observer-calibration/qualification.json').read_text())['passed']
    CASE.mkdir(exist_ok=False);vm=CASE/'vm';vm.mkdir();recover('v62-native-resume',vm/'disk.img')
    before=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    payload=OUT/'profile.exe';build=json.loads((OUT/'build.json').read_text());assert sha(payload)==build['exe_sha256']
    changes=[rec.install(vm/'disk.img',startup,payload.read_bytes()),rec.install(vm/'disk.img','/B63PROF.TXT',b'V63 NOT EXECUTED\n')]
    targets();reader=Reader();exe=reader.exe;app=R.parent/'86box-eisa-master-local/app';deps=R.parent/'86box-ezra-local/deps/ucrt64/bin'
    os.environ['PATH']=str(app)+';'+str(deps)+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(app/'plugins/platforms')
    os.environ['W2K_PROFILE_V63_CFG']=str(OUT/'targets.txt');os.environ['W2K_UD63_OUTPUT']=str(OUT/'UD');os.environ['W2K_UD63_PHASE']='403000'
    (CASE/'plan.json').write_text(json.dumps(dict(source_checkpoint_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',config_SHA256=sha(vm/'86box.cfg'),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},changes=changes,emulator_SHA256=sha(exe),target_SHA256=sha(OUT/'targets.json'),workload_SHA256=sha(payload),guest_patches=False,private_desktop=True,performance_measurement=False,ISO_attached=False,strict_modified=False),indent=2))
    assert '.iso' not in (vm/'86box.cfg').read_text().lower()
    user=C.WinDLL('user32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE]
    desk='W2KV63Profile'+str(os.getpid());dh=user.CreateDesktopW(desk,None,None,0,0x87,None);assert dh,C.get_last_error()
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(private.STARTUPINFO),C.POINTER(private.PROCESSINFO)];k.CreateProcessW.restype=W.BOOL
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.CloseHandle.argtypes=[W.HANDLE];k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
    si=private.STARTUPINFO();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+desk;si.dwFlags=1;si.wShowWindow=0;pi=private.PROCESSINFO();history=[];paused=False;ram=None
    args=[str(exe),'-P',str(vm),'-R',str(rec.NT4/'emulator52/roms'),'-L',str(OUT/'86box.log')];command=C.create_unicode_buffer(subprocess.list2cmdline(args))
    try:
        assert k.CreateProcessW(str(exe),command,None,None,False,0x08000000,None,str(app),C.byref(si),C.byref(pi)),C.get_last_error();k.CloseHandle(pi.hThread)
        for elapsed in range(30,1801,30):
            assert k.WaitForSingleObject(pi.hProcess,30000)==258,'Owned VM exited unexpectedly'
            assert reader.nt.NtSuspendProcess(pi.hProcess)==0;paused=True
            ram,profile=reader.capture(pi.hProcess);result=rec.summary(ram);phase=marker(ram,result)
            item=dict(host_wait_budget_seconds=elapsed,model_tsc=profile['model_tsc'],process_names=[p['name'] for p in result['processes']],phase=phase,bugcheck=result['bugcheck']);history.append(item)
            print('PROFILE_PROGRESS',elapsed,phase['values'][1] if phase else None,len(result['processes']),flush=True)
            if result['bugcheck'][0]!='0x0' or phase and phase['values'][1]==0x63d00d or elapsed==1800:break
            assert reader.nt.NtResumeProcess(pi.hProcess)==0;paused=False
        assert paused
        result.update(stopped_snapshot=True,profile_workload_phase=phase,classification='PROFILE_COMPLETE' if phase and phase['values'][1]==0x63d00d else 'BUGCHECK' if result['bugcheck'][0]!='0x0' else 'PROFILE_TIMEOUT',production_promoted=False)
        (OUT/'guest-ram.bin').write_bytes(ram);(OUT/'result.json').write_text(json.dumps(result,indent=2));(OUT/'counters.json').write_text(json.dumps(profile,indent=2));(OUT/'history.json').write_text(json.dumps(history,indent=2))
    finally:
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:k.TerminateProcess(pi.hProcess,0);k.WaitForSingleObject(pi.hProcess,5000)
            k.CloseHandle(pi.hProcess)
        user.CloseDesktop(dh)
    after=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:log=fs.content('/B63PROF.TXT').decode(errors='replace');(CASE/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    (CASE/'result.json').write_text(json.dumps(dict(result=result,log=log,binary_drift=[p for p in set(before)|set(after) if before.get(p)!=after.get(p)],before=before,after=after,clean_shutdown=False),indent=2))
    pack(vm/'disk.img',STORE/'storage/objects',STORE/'v63-profile-b1-disk-CAS.json');compress_trace(CASE/'PAGEFILE.raw',STORE/'v63-profile-b1-PAGEFILE.gz');compress_trace(OUT/'guest-ram.bin',STORE/'v63-profile-b1-RAM.gz')
    print('PROFILE_FINAL',result['classification'],log,flush=True)

if __name__=='__main__':run()
