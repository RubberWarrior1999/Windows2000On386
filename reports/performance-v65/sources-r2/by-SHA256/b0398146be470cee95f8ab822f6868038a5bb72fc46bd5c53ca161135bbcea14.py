"""Reuse the source-bound private launcher, with a separate case and payload."""
import inspect
import json
import re
import sys
import zipfile
from perf_storage_v59 import R, sha
import run_contracts_perf_v65 as previous

PROFILES = {
    'am386':('asus386','am386dx',40000000,1,'387'),
    'dx2':('486sp3g','i486dx2',66666666,2,'internal'),
    'dx4':('486sp3g','idx4',100000000,3,'internal'),
    'am5x86-133':('486sp3g','am5x86',133333333,4,'internal'),
    'am5x86-160':('486sp3g','am5x86',160000000,4,'internal'),
}


def configure_vm(vm, profile):
    machine,family,hz,multi,fpu=PROFILES[profile]
    path=vm/'86box.cfg';text=path.read_text()
    for key,value in dict(machine=machine,cpu_family=family,cpu_speed=hz,cpu_multi=multi,fpu_type=fpu).items():
        text,n=re.subn(r'^'+key+r'\s*=.*$',key+' = '+str(value),text,flags=re.M)
        assert n==1,(key,n)
    assert 'mem_size = 32768' in text and 'cpu_use_dynarec = 0' in text and '.iso' not in text.lower()
    path.write_text(text)
    receipt=dict(profile=profile,machine=machine,family=family,hz=hz,multiplier=multi,
        expected_bus_hz=hz/multi,configuration_before_time_sync_SHA256=sha(path),physical_CPU_certified=False,
        payload_and_disk_checkpoint_same=True,memory_bytes=32<<20)
    if machine=='486sp3g':
        stage=R/'documentation/maintenance-20261205-v62-cleanup'
        plan=json.loads((stage/'plan.json').read_text())
        case=next(d for d in plan['disks'] if d['case']=='dx2-sp3g-f1-resume')
        row=next(x for x in case['sidecars'] if x['archive_name'].endswith('/nvr/486sp3g.nvr'))
        with zipfile.ZipFile(stage/'vm-sidecars.zip') as archive:data=archive.read(row['archive_name'])
        assert __import__('hashlib').sha256(data).hexdigest()==row['SHA256']
        (vm/'nvr/486sp3g.nvr').write_bytes(data)
        receipt['board_NVR_source']=row
    (vm.parent/'profile-config.json').write_text(json.dumps(receipt,indent=2))


def main(trial, profile='am386'):
    source = inspect.getsource(previous.main)
    assert source.count('guest_contracts_perf_v65.c') == 1
    source = source.replace('guest_contracts_perf_v65.c', 'guest_contracts_perf_v65_r2.c')
    source = source.replace('v65-consumer-b', 'v65r2-consumer-b')
    source = source.replace('CASE=case,Reader=Reader)',
        'CASE=case,Reader=Reader,configure_vm=configure_vm,CPU_PROFILE=CPU_PROFILE)')
    source = source.replace("exec(compile(code,'v65-source-bound-hidden-consumer-pilot','exec'),scope)",
        "(out/'launcher-source.py').write_text(code);exec(compile(code,'v65-source-bound-hidden-consumer-pilot','exec'),scope)")
    # A bounded 15 minute pilot; keep timeout as an explicit negative result.
    # The base launcher polls every 30 s and terminates only its owned process.
    source = source.replace("anchor=\"before=binaries(vm/'disk.img');\";", 
        "code=code.replace('range(30,1801,30)', 'range(30,901,30)').replace('elapsed==1800', 'elapsed==900');"
        "code=code.replace(\"before=binaries(vm/'disk.img');\",\"configure_vm(vm,CPU_PROFILE);before=binaries(vm/'disk.img');\");"
        "anchor=\"before=binaries(vm/'disk.img');\";")
    scope = dict(previous.__dict__, ROOT=R / 'reports/performance-v65/revision-r2',
                 configure_vm=configure_vm,CPU_PROFILE=profile)
    exec(compile(source, 'v65-r2-owned-launcher', 'exec'), scope)
    print('V65_R2_LAUNCH', trial, profile, 'launcher_SHA256', sha(__file__), flush=True)
    scope['main'](trial)


if __name__ == '__main__':
    main(int(sys.argv[1]),sys.argv[2] if len(sys.argv)>2 else 'am386')
