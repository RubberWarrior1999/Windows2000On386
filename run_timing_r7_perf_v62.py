"""One new private Am386 clone from the selected v62 CAS; no global DLL patch."""
import json
import shutil
import time

from perf_storage_v59 import R, OUT as STORE, sha, pack, compress_trace
from cleanup_media_perf_v62 import recover
from run_persistence_v60 import binaries
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
import recover_windows_v57x as rec
import runtime_harness_v58
from runtime_pilots_perf_v62 import run as complete_on_launcher
from boot_profiles_v58 import run

OUT = R/'reports/performance-v62/continuation-r7'
CASE = STORE/'windows/v62-pilots-r7'
LABEL = 'perf-v62-pilots-r7'
LOGS = ['/B62WR.TXT', '/B62KT.TXT', '/B62KC.TXT']


def main():
    assert not CASE.exists(), 'New case required; never overwrite a previous experiment'
    payload = OUT/'kernel32-timing.exe'
    # This builder uses the existing, hash-identified compiler and i386 ISA flags.
    manifest = build(R/'kernel32_timing_perf_v62.c', payload, ['-lkernel32'])
    pefile = dependency('pefile')
    pe = pefile.PE(str(payload))
    source = pefile.PE(str(R/'reports/performance-v62/active/kernel32.dll'))
    exports = {x.name.decode() for x in source.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    imports = {d.dll.decode(): [i.name.decode() if i.name else '#'+str(i.ordinal)
                               for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT}
    assert {k.lower() for k in imports} == {'kernel32.dll'}
    assert all(n in exports for names in imports.values() for n in names)
    manifest.update(imports=imports, all_imports_present_in_exact_active_KERNEL32=True,
                    global_integration=False, counted_cases_per_phase=2,
                    timed_cases_per_phase=8, phases=['A', 'A', 'B', 'A'])
    (OUT/'kernel32-build.json').write_text(json.dumps(manifest, indent=2))
    CASE.mkdir(); vm = CASE/'vm'; vm.mkdir()
    recover('v62-native-resume', vm/'disk.img')
    before = binaries(vm/'disk.img')
    expected = {'NTOSKRNL.EXE': 'edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e',
                'KERNEL32.DLL': 'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6',
                'SFC.DLL': '6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'}
    for name, digest in expected.items():
        assert before['/WINNT.1/SYSTEM32/'+name] == digest
    fs = rec.FAT16(vm/'disk.img')
    try:
        startup = next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:
        fs.close()
    launcher = OUT/'launcher.exe'
    launcher_manifest = json.loads((OUT/'launcher-build.json').read_text())
    assert sha(launcher) == launcher_manifest['exe_sha256']
    changes = [rec.install(vm/'disk.img', startup, launcher.read_bytes()),
               rec.install(vm/'disk.img', '/B62KR.EXE', payload.read_bytes())]
    for path in LOGS:
        changes.append(rec.install(vm/'disk.img', path, b'V62 R7 SENTINEL NOT EXECUTED\r\n'))
    prepared = binaries(vm/'disk.img')
    (CASE/'before-binaries.json').write_text(json.dumps(before, indent=2))
    (CASE/'prepared-binaries.json').write_text(json.dumps(prepared, indent=2))
    config = (vm/'86box.cfg').read_text()
    assert '.iso' not in config.lower() and 'hdd_01_fn = disk.img' in config
    assert 'cpu_family = am386dx' in config and 'cpu_use_dynarec = 0' in config
    plan = dict(revision='v62-r7', source='functional Am386 v62 CAS',
        source_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',
        changes=changes, config_SHA256=sha(vm/'86box.cfg'),
        NVR={p.name: sha(p) for p in (vm/'nvr').iterdir() if p.is_file()},
        payload=manifest, private_desktop=True, SFC_native=True,
        no_system_DLL_file_installed=True, no_ISO_attached=True, production_promoted=False,
        scope='Single cold boot, A/A/B/A in one process. Counted two-case passes are separate from timed eight-case batches. No systemwide frequency or CPU-cycle claim.')
    (CASE/'plan.json').write_text(json.dumps(plan, indent=2))
    (OUT/'location.json').write_text(json.dumps(dict(case=str(CASE), label=LABEL), indent=2))
    runtime_harness_v58.run = complete_on_launcher
    began = time.time()
    run(CASE, vm, LABEL, 1800, 1560)
    collect(prepared, began, LABEL)


def collect(prepared, began, label):
    vm = CASE/'vm'
    runtime = json.loads((CASE/'result.json').read_text())
    assert runtime.get('stopped_snapshot'), 'No coherent stopped snapshot; preserve files as instrumental evidence'
    after = binaries(vm/'disk.img')
    fs = rec.FAT16(vm/'disk.img')
    try:
        guest_logs = {p: fs.content(p).decode(errors='replace') for p in LOGS if p in fs.files}
        (CASE/'PAGEFILE.raw').write_bytes(fs.content('/PAGEFILE.SYS'))
    finally:
        fs.close()
    report = dict(host_elapsed=time.time()-began, logs=guest_logs,
        unexpected_binary_drift=[dict(path=p, before=prepared.get(p), after=after.get(p))
            for p in sorted(set(prepared)|set(after))
            if prepared.get(p) != after.get(p) and p != '/B62RT.EXE'],
        expected_resource_output=after.get('/B62RT.EXE'),
        production_promoted=False, global_entry_certificate=False,
        Windows_system_speedup_claim=False, clean_shutdown=False)
    (CASE/'timing.json').write_text(json.dumps(report, indent=2))
    (CASE/'after-binaries.json').write_text(json.dumps(after, indent=2))
    print(json.dumps(report, indent=2), flush=True)
    pack(vm/'disk.img', STORE/'storage/objects', STORE/'v62-pilots-r7-disk-CAS.json')
    compress_trace(CASE/'PAGEFILE.raw', STORE/'v62-pilots-r7-PAGEFILE.gz')
    compress_trace(R/'reports'/label/'guest-ram.bin', STORE/'v62-pilots-r7-RAM.gz')


def retry_prepared():
    """Retry only the proven not-started desktop failure; never reuse a running VM."""
    original = R/'reports'/LABEL/'result.json'
    result = json.loads(original.read_text())
    assert result.get('started') is False and result.get('winerror') == 5
    plan = json.loads((CASE/'plan.json').read_text())
    vm = CASE/'vm'
    assert sha(vm/'86box.cfg') == plan['config_SHA256']
    assert {p.name: sha(p) for p in (vm/'nvr').iterdir() if p.is_file()} == plan['NVR']
    prepared = json.loads((CASE/'prepared-binaries.json').read_text())
    assert binaries(vm/'disk.img') == prepared
    evidence = CASE/'desktop-denied-attempt'; evidence.mkdir(exist_ok=False)
    shutil.copyfile(CASE/'result.json', evidence/'case-result.json')
    shutil.copyfile(original, evidence/'runtime-result.json')
    (evidence/'retry.json').write_text(json.dumps(dict(reason='ERROR_ACCESS_DENIED creating private desktop in restricted process; no guest started',
        original_runtime_SHA256=sha(original), prepared_disk_SHA256=sha(vm/'disk.img'),
        runner_SHA256=sha(__file__), label=LABEL+'-retry'), indent=2))
    runtime_harness_v58.run = complete_on_launcher
    began = time.time()
    run(CASE, vm, LABEL+'-retry', 1800, 1560)
    collect(prepared, began, LABEL+'-retry')


if __name__ == '__main__':
    import sys
    retry_prepared() if '--retry-prepared' in sys.argv else main()
