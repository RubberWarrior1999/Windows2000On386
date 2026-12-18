"""Reuse the source-bound private launcher, with a separate case and payload."""
import inspect
import json
import re
import sys
import zipfile
import struct
from perf_storage_v59 import R, sha
import run_contracts_perf_v65 as previous

PROFILES = {
    'am386':('asus386','am386dx',40000000,1,'387'),
    'dx2':('486sp3g','i486dx2',66666666,2,'internal'),
    'dx4':('486sp3g','idx4',100000000,3,'internal'),
    'am5x86-133':('486sp3g','am5x86',133333333,4,'internal'),
    'am5x86-160':('486sp3g','am5x86',160000000,4,'internal'),
}


class WideReader(previous.Reader):
    """Same calibrated observer ABI, with the rest of the owned 128 MiB RAM."""
    def capture(self,handle):
        ram,result=super().capture(handle)
        import observer_reader_perf_v63 as host
        address=self.base(handle)
        assert len(self.symbols['ram'])==1 and len(ram)==32<<20
        pointer=struct.unpack('<Q',host.probe.read(handle,address+self.symbols['ram'][0],8))[0]
        ram+=b''.join(host.probe.read(handle,pointer+offset,1<<20)
                      for offset in range(32<<20,128<<20,1<<20))
        assert struct.unpack('<Q',host.probe.read(handle,address+self.symbols['tsc'][0],8))[0]==result['model_tsc']
        result['snapshot_RAM_bytes']=len(ram)
        return ram,result


def configure_vm(vm, profile):
    machine,family,hz,multi,fpu=PROFILES[profile]
    path=vm/'86box.cfg';text=path.read_text()
    for key,value in dict(machine=machine,cpu_family=family,cpu_speed=hz,cpu_multi=multi,fpu_type=fpu).items():
        text,n=re.subn(r'^'+key+r'\s*=.*$',key+' = '+str(value),text,flags=re.M)
        assert n==1,(key,n)
    if machine=='486sp3g':
        # Use this board's onboard IDE, matching the archived platform config.
        text,n=re.subn(r'^hdc_1\s*=.*$','hdc_1 = none',text,flags=re.M)
        assert n==1,n
        text,n=re.subn(r'^mem_size\s*=.*$','mem_size = 131072',text,flags=re.M)
        assert n==1,n
    assert ('mem_size = 32768' if machine=='asus386' else 'mem_size = 131072') in text and 'cpu_use_dynarec = 0' in text and '.iso' not in text.lower()
    path.write_text(text)
    receipt=dict(profile=profile,machine=machine,family=family,hz=hz,multiplier=multi,
        expected_bus_hz=hz/multi,configuration_before_time_sync_SHA256=sha(path),physical_CPU_certified=False,
        payload_and_disk_checkpoint_same=True,memory_bytes=(32 if machine=='asus386' else 128)<<20,
        memory_matches_archived_board_profile=True)
    if machine=='486sp3g':
        stage=R/'documentation/maintenance-20261205-v62-cleanup'
        plan=json.loads((stage/'plan.json').read_text())
        case=next(d for d in plan['disks'] if d['case']=='dx2-sp3g-f1-resume')
        row=next(x for x in case['sidecars'] if x['archive_name'].endswith('/nvr/486sp3g.nvr'))
        with zipfile.ZipFile(stage/'vm-sidecars.zip') as archive:data=archive.read(row['archive_name'])
        assert __import__('hashlib').sha256(data).hexdigest()==row['SHA256']
        # The archived BIOS profile has both HDD types disabled. Configure the
        # private C drive using the same standard user-type geometry as the
        # retained disk. The running trials and archive are never edited.
        before=data;data=bytearray(data);assert len(data)==128
        data[0x12]=0xf0;data[0x19]=47;data[0x1a]=0
        struct.pack_into('<HBH',data,0x1b,4390,16,65535)
        data[0x20]=8;struct.pack_into('<HB',data,0x21,4390,63);data[0x24:0x2d]=bytes(9)
        data[0x2e:0x30]=(sum(data[0x10:0x2e])&65535).to_bytes(2,'big')
        (vm/'nvr/486sp3g.nvr').write_bytes(data)
        receipt['board_NVR_source']=row
        receipt['private_CMOS_geometry']=dict(C=47,cylinders=4390,heads=16,sectors=63,D='absent',
            before_SHA256=row['SHA256'],after_SHA256=sha(vm/'nvr/486sp3g.nvr'),
            changed_offsets=[i for i,(a,b) in enumerate(zip(before,data)) if a!=b],
            BIOS_acceptance_pending=True,reason='Source-qualified DX4 video showed all HDD types None and DISK BOOT FAILURE')
    (vm.parent/'profile-config.json').write_text(json.dumps(receipt,indent=2))


def main(trial, profile='am386'):
    if (R/'PAUSE_NEW_V65_IMAGES').exists():
        raise RuntimeError('NEW_V65_IMAGES_PAUSED_BY_V66_STORAGE_POLICY')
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
                 configure_vm=configure_vm,CPU_PROFILE=profile,
                 Reader=previous.Reader if profile=='am386' else WideReader)
    exec(compile(source, 'v65-r2-owned-launcher', 'exec'), scope)
    print('V65_R2_LAUNCH', trial, profile, 'launcher_SHA256', sha(__file__), flush=True)
    scope['main'](trial)


if __name__ == '__main__':
    main(int(sys.argv[1]),sys.argv[2] if len(sys.argv)>2 else 'am386')
