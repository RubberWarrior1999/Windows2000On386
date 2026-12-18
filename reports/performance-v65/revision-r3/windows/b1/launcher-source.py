def run():
    assert json.loads((R/'reports/performance-v64/observer-calibration-r2/qualification.json').read_text())['passed']
    CASE.mkdir(exist_ok=False);vm=CASE/'vm';vm.mkdir();recover('v62-native-resume',vm/'disk.img')
    configure_vm(vm,CPU_PROFILE);config=vm/'86box.cfg';cfg=config.read_text();assert 'time_sync' not in cfg;config.write_text(cfg.replace('[Machine]\n','[Machine]\ntime_sync = disabled\n'));before=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    payload=OUT/'profile.exe';build=json.loads((OUT/'build.json').read_text());assert sha(payload)==build['exe_sha256']
    changes=[rec.install(vm/'disk.img',startup,payload.read_bytes()),rec.install(vm/'disk.img','/B65LAB.TXT',b'V63 NOT EXECUTED\n')]
    clock=json.loads((R/'reports/performance-v63/PIT-calibration-current.json').read_text());clock_path=Path(clock['path']);assert sha(clock_path/'build.json')==clock['build_SHA256']
    changes.extend([rec.install(vm/'disk.img','/V63PIT.SYS',(clock_path/'V63PIT.SYS').read_bytes()),rec.install(vm/'disk.img','/B65PIT.EXE',(clock_path/'pit-client.exe').read_bytes())])
    for log in ['/B65ROA.TXT','/B65ROB.TXT','/B63PIT.TXT']:changes.append(rec.install(vm/'disk.img',log,b'V65 NOT EXECUTED\n'))
    targets();reader=Reader();exe=reader.exe;app=R.parent/'86box-eisa-master-local/app';deps=R.parent/'86box-ezra-local/deps/ucrt64/bin'
    os.environ['PATH']=str(app)+';'+str(deps)+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(app/'plugins/platforms')
    os.environ['W2K_PROFILE_V63_CFG']=str(OUT/'targets.txt');os.environ['W2K_UD63_OUTPUT']=str(OUT/'UD');os.environ['W2K_UD63_PHASE']='404000'
    (CASE/'plan.json').write_text(json.dumps(dict(source_checkpoint_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',config_SHA256=sha(vm/'86box.cfg'),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},changes=changes,emulator_SHA256=sha(exe),target_SHA256=sha(OUT/'targets.json'),workload_SHA256=sha(payload),guest_patches=False,private_desktop=True,performance_measurement=False,ISO_attached=False,strict_modified=False),indent=2))
    assert '.iso' not in (vm/'86box.cfg').read_text().lower()
    user=C.WinDLL('user32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE]
    desk='W2KV65Consumer'+str(os.getpid());dh=user.CreateDesktopW(desk,None,None,0,0x87,None);assert dh,C.get_last_error()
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
            if result['bugcheck'][0]!='0x0' or phase and phase['values'][1]==0x65d00d or elapsed==1800:break
            assert reader.nt.NtResumeProcess(pi.hProcess)==0;paused=False
        assert paused
        result.update(stopped_snapshot=True,profile_workload_phase=phase,classification='PROFILE_COMPLETE' if phase and phase['values'][1]==0x65d00d else 'BUGCHECK' if result['bugcheck'][0]!='0x0' else 'PROFILE_TIMEOUT',production_promoted=False)
        (OUT/'guest-ram.bin').write_bytes(ram);(OUT/'result.json').write_text(json.dumps(result,indent=2));(OUT/'counters.json').write_text(json.dumps(profile,indent=2));(OUT/'history.json').write_text(json.dumps(history,indent=2))
    finally:
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:k.TerminateProcess(pi.hProcess,0);k.WaitForSingleObject(pi.hProcess,5000)
            k.CloseHandle(pi.hProcess)
        user.CloseDesktop(dh)
    fs=rec.FAT16(vm/'disk.img')
    try:extra_logs={p:fs.content(p).decode(errors='replace') for p in ['/B65ROA.TXT','/B65ROB.TXT','/B63PIT.TXT']}
    finally:fs.close()
    (OUT/'extra-logs.json').write_text(json.dumps(extra_logs,indent=2))
    after=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:log=fs.content('/B65LAB.TXT').decode(errors='replace');(CASE/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    (CASE/'result.json').write_text(json.dumps(dict(result=result,log=log,binary_drift=[p for p in set(before)|set(after) if before.get(p)!=after.get(p)],before=before,after=after,clean_shutdown=False),indent=2))
    pack(vm/'disk.img',STORE/'storage/objects',STORE/'v65r3-consumer-b1-disk-CAS.json');compress_trace(CASE/'PAGEFILE.raw',STORE/'v65r3-consumer-b1-PAGEFILE.gz');compress_trace(OUT/'guest-ram.bin',STORE/'v65r3-consumer-b1-RAM.gz')
    print('PROFILE_FINAL',result['classification'],log,flush=True)
