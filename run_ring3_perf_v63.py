"""Independent cold boots from the same selected v62 CAS and cfg/NVR snapshot."""
import argparse,json,time,shutil
from perf_storage_v59 import R,OUT as STORE,sha,pack,compress_trace
from cleanup_media_perf_v62 import recover
from run_persistence_v60 import binaries
from build_checkpoint_probes_v58 import build
import recover_windows_v57x as rec
import runtime_harness_v58
from runtime_pilots_perf_v62 import run as finish_launcher
from boot_profiles_v58 import run
OUT=R/'reports/performance-v63'

def main():
    p=argparse.ArgumentParser();p.add_argument('trial',type=int);p.add_argument('--prepared',action='store_true');p.add_argument('--high',action='store_true');p.add_argument('--pit-after',action='store_true');a=p.parse_args();assert 1<=a.trial<=100000
    label='perf-v63-ring3-'+('high-' if a.high else '')+'b'+str(a.trial);case=STORE/'windows'/label.removeprefix('perf-');vm=case/'vm'
    if not a.prepared:
        case.mkdir(exist_ok=False);vm.mkdir();recover('v62-native-resume',vm/'disk.img')
        before=binaries(vm/'disk.img');(case/'before-binaries.json').write_text(json.dumps(before,indent=2))
        fs=rec.FAT16(vm/'disk.img')
        try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
        finally:fs.close()
        assert not a.pit_after or a.high
        launcher=OUT/'ring3'/('launcher-high-pit.exe' if a.pit_after else 'launcher-high.exe' if a.high else 'launcher.exe')
        if not launcher.exists():
            source=launcher.with_suffix('.c');body=(R/'pilot_launcher_perf_v62.c').read_text().replace('180000','900000')
            if a.pit_after:
                body=body.replace('B62SD.EXE','B63PIT.EXE').replace('n<1;n++','n<2;n++')
            if a.high:
                assert body.count('FALSE,CREATE_NO_WINDOW,')==1
                body=body.replace('FALSE,CREATE_NO_WINDOW,','FALSE,CREATE_NO_WINDOW|CREATE_SUSPENDED|HIGH_PRIORITY_CLASS,')
                anchor='  wait=WaitForSingleObject(pi.hProcess,900000);'
                assert body.count(anchor)==1
                setup='''  if(!SetThreadPriority(pi.hThread,THREAD_PRIORITY_HIGHEST)){text("PRIORITY_ERROR\\r\\n");TerminateProcess(pi.hProcess,0x630bad);ExitProcess(71);}
  text("PRIORITY class ");hex(GetPriorityClass(pi.hProcess));text(" thread ");hex(GetThreadPriority(pi.hThread));text("\\r\\n");
  if(ResumeThread(pi.hThread)==0xffffffff)ExitProcess(72);
'''
                body=body.replace(anchor,setup+anchor)
            source.write_text(body)
            (launcher.with_suffix('.build.json')).write_text(json.dumps(build(source,launcher,['-lkernel32']),indent=2))
        payload=OUT/'ring3/ring3.exe';m=json.loads((OUT/'ring3/build.json').read_text());assert sha(payload)==m['exe_sha256']
        changes=[rec.install(vm/'disk.img',startup,launcher.read_bytes()),rec.install(vm/'disk.img','/B62KR.EXE',payload.read_bytes())]
        if a.pit_after:
            clock=json.loads((OUT/'PIT-calibration-current.json').read_text());clock_path=__import__('pathlib').Path(clock['path'])
            assert sha(clock_path/'build.json')==clock['build_SHA256']
            changes.extend([rec.install(vm/'disk.img','/V63PIT.SYS',(clock_path/'V63PIT.SYS').read_bytes()),rec.install(vm/'disk.img','/B63PIT.EXE',(clock_path/'pit-client.exe').read_bytes())])
        logs=['/B62WR.TXT','/B63RG.TXT']+(['/B63PIT.TXT'] if a.pit_after else [])
        for path in logs:changes.append(rec.install(vm/'disk.img',path,b'V63 SENTINEL NOT EXECUTED\n'))
        prepared=binaries(vm/'disk.img');(case/'prepared-binaries.json').write_text(json.dumps(prepared,indent=2))
        (case/'plan.json').write_text(json.dumps(dict(trial=a.trial,source_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',source_CAS=str(STORE/'v62-native-resume-disk-CAS.json'),config_SHA256=sha(vm/'86box.cfg'),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},payload_SHA256=sha(payload),launcher_SHA256=sha(launcher),priority_profile='HIGH_CLASS_HIGHEST_THREAD_REQUESTED' if a.high else 'NORMAL_INHERITED',PIT_fixture_after_all_benchmark_measurements=a.pit_after,changes=changes,independent_cold_boot=True,source_saved_RAM_used=False,system_DLL_installation=False,ISO_attached=False,private_desktop=True,production_promoted=False),indent=2))
    else:
        assert case.is_dir() and not (R/'reports'/label).exists()
        prepared=json.loads((case/'prepared-binaries.json').read_text());assert binaries(vm/'disk.img')==prepared
    assert '.iso' not in (vm/'86box.cfg').read_text().lower()
    runtime_harness_v58.run=finish_launcher
    began=time.time();run(case,vm,label,1800,1560)
    result=json.loads((case/'result.json').read_text());assert result.get('stopped_snapshot')
    after=binaries(vm/'disk.img');fs=rec.FAT16(vm/'disk.img')
    try:
        paths=['/B62WR.TXT','/B63RG.TXT']+(['/B63PIT.TXT'] if a.pit_after else [])
        logs={p:fs.content(p).decode(errors='replace') for p in paths}
        (case/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:fs.close()
    drift=[dict(path=p,before=prepared.get(p),after=after.get(p)) for p in sorted(set(prepared)|set(after)) if prepared.get(p)!=after.get(p)]
    report=dict(host_elapsed=time.time()-began,logs=logs,binary_drift=drift,prepared_binary_count=len(prepared),production_promoted=False,clean_shutdown=False)
    (case/'ring3-result.json').write_text(json.dumps(report,indent=2));print('GUEST_PROBE_COMPLETE',a.trial,'PASS' if 'V63 RING3 PASS' in logs['/B63RG.TXT'] else 'INCOMPLETE_OR_FAIL','binary drift',len(drift),flush=True)
    pack(vm/'disk.img',STORE/'storage/objects',STORE/(label.removeprefix('perf-')+'-disk-CAS.json'))
    compress_trace(case/'PAGEFILE.raw',STORE/(label.removeprefix('perf-')+'-PAGEFILE.gz'))
    compress_trace(R/'reports'/label/'guest-ram.bin',STORE/(label.removeprefix('perf-')+'-RAM.gz'))

if __name__=='__main__':main()
