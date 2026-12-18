"""Private platform comparisons; source-bound, BIOS-only F1 input experiment.

The optional input writes ONLY the stopped guest BIOS keyboard ring, before NT
loads. It is explicitly distinct from passive observation and never touches code.
"""
import ctypes as C,hashlib,inspect,json,re,shutil,struct,sys,types
from ctypes import wintypes as W
from perf_storage_v59 import R,OUT,materialize,sha,allocation
import recover_windows_v57x as previous
from boot_profiles_v58 import Host

def bios_f1(handle,base,data,result,elapsed,case):
    receipt=case/'BIOS-F1-input.json'
    if receipt.exists() or elapsed<60 or result.get('kernel_present'):return
    cpu=result.get('emulator_CPU',{})
    if cpu.get('cs_base')!='0xf0000' or not 0xe850<=int(cpu.get('pc','0'),16)<=0xe880:return
    import device_text_v58 as video
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    assert nt.NtSuspendProcess(handle)==0
    try:
        captured=video.capture(handle);lines=[s for v in captured for p in v['text_planes'] for s in p['lines']]
        if not any('CMOS checksum error' in s for s in lines) or not any('Press F1 to continue' in s for s in lines):return
        probe=video.probe;bda=probe.read(handle,base+0x400,256);head,tail=struct.unpack_from('<HH',bda,0x1a);start,end=struct.unpack_from('<HH',bda,0x80)
        assert start==0x1e and end==0x3e and head==tail and start<=tail<end and not tail%2,(head,tail,start,end)
        nxt=tail+2 if tail+2<end else start;k=C.WinDLL('kernel32',use_last_error=True);k.WriteProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
        key=0x5300 if 'setup' in case.name else 0x3b00
        writes=[(base+0x400+tail,struct.pack('<H',key)),(base+0x41c,struct.pack('<H',nxt))];record=dict(kind='BIOS_KEYBOARD_RING_DEL_SETUP' if key==0x5300 else 'BIOS_KEYBOARD_RING_F1',elapsed=elapsed,guest_kernel_present=False,observed_CPU=cpu,BIOS_lines=lines,before_BDA_SHA256=hashlib.sha256(bda).hexdigest(),old_head=head,old_tail=tail,new_tail=nxt,physical_writes=[dict(address=hex(a-base),bytes=b.hex()) for a,b in writes],guest_code_modified=False,Windows_memory_modified=False,host_GUI_input=False,protected_checkpoint_modified=False)
        for address,raw in writes:
            buf=C.create_string_buffer(raw);done=C.c_size_t();assert k.WriteProcessMemory(handle,address,buf,len(raw),C.byref(done)) and done.value==len(raw);assert probe.read(handle,address,len(raw))==raw
        record['after_BDA_SHA256']=hashlib.sha256(probe.read(handle,base+0x400,256)).hexdigest();receipt.write_text(json.dumps(record,indent=2));print('BIOS key queued in private guest only',hex(key),flush=True)
    finally:assert nt.NtResumeProcess(handle)==0

def run_private(vm,label,seconds,post,case,inject):
    code=inspect.getsource(previous.run).replace('probe=private.probe;messages=[];read_bytes=0','return []\n        probe=private.probe;messages=[];read_bytes=0')
    def changed(fn):
        source=inspect.getsource(fn);needle="        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)";assert source.count(needle)==1
        source=source.replace(needle,"        nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long\n        assert nt.NtSuspendProcess(info.hProcess)==0\n        data=b''.join(probe.read(info.hProcess,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))\n"+needle).replace('stopped_snapshot=False','stopped_snapshot=True')
        needle="            print('Invisible checkpoint'";assert source.count(needle)==1
        source=source.replace(needle,"            perf_observer(info.hProcess,base,data,result,(round+1)*10)\n"+needle)
        return source
    sys.path.insert(0,str(previous.NT4));import boot_86box_private_v14 as private
    def observer(h,b,d,r,t):
        if inject:bios_f1(h,b,d,r,t,case)
        elif '4dps' in case.name:
            from perf_chipset_observer_v59 import observe
            observe(h,r,t,case)
            if 'ports' in case.name:
                from perf_ide_observer_v59 import observe as ide_observe
                ide_observe(h,r,t,case)
    private.perf_observer=observer
    ns=dict(previous.__dict__);ns['VM']=vm;ns['inspect']=types.SimpleNamespace(getsource=changed);exec(compile(code,'v59-private-platform','exec'),ns);ns['run'](label,seconds,post)

def main():
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('tag',choices=['dx2-sp3g-f1','dx2-sp3g-cold','dx2-sp3g-setup','dx2-4dps-observe']);ap.add_argument('--suffix',default='');ap.add_argument('--cold-source',default='dx2-sp3g-f1');ap.add_argument('--configure-drive',action='store_true');a=ap.parse_args()
    tag=a.tag;assert all(c.isalnum() or c=='-' for c in a.suffix+a.cold_source)
    label=tag+('-'+a.suffix if a.suffix else '')
    case=OUT/'windows'/label;vm=case/'vm';protected=R/'reports/performance-v58/protected-am386-explorer'
    if case.exists():
        assert not (case/'plan.json').exists() and not (case/'result.json').exists() and vm.exists(),'Only a never-started preparation may resume'
        with (case/'preparation-attempts.jsonl').open('a') as f:f.write(json.dumps(dict(previous='Preparation incomplete; no VM launched',reserve_bytes=1<<30,reserve_budget='128 MiB final RAM + 256 MiB disk growth allowance + 128 MiB instrumentation + 512 MiB safety; private 900-second board test'))+'\n')
    else:case.mkdir(parents=True);vm.mkdir()
    if (vm/'disk.img').exists():
        expected=json.loads((OUT/'storage/am386-checkpoint.json').read_text());assert sha(vm/'disk.img')==expected['SHA256'],'Existing preparation disk changed'
        identity=dict(SHA256=expected['SHA256'],logical_bytes=expected['bytes'],allocated_bytes=allocation(vm/'disk.img'),resumed_verified_unstarted_clone=True)
    else:identity=materialize(OUT/'storage/am386-checkpoint.json',vm/'disk.img',reserve_bytes=1<<30)
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    shutil.copytree(protected/'nvr',vm/'nvr',dirs_exist_ok=True)
    for p in (vm/'nvr').iterdir():
        if p.is_file():p.chmod(0o666)
    machine='4dps' if '4dps' in tag else '486sp3g';config=(protected/'86box.cfg').read_text()
    for key,value in dict(machine=machine,cpu_family='i486dx2',cpu_speed=66666666,cpu_multi=2,fpu_type='internal',mem_size=131072).items():config=re.sub(r'^'+key+r'\s*=.*$',key+' = '+str(value),config,flags=re.M)
    config=re.sub(r'\n\[Storage controllers\]\nhdc_1 = ide_isa_2ch\n','\n',config)
    if tag=='dx2-sp3g-cold':source=OUT/'windows'/a.cold_source/'vm/nvr/486sp3g.nvr'
    else:source=R/'reports/performance-v58/windows'/('dx2-chs-extended' if machine=='4dps' else 'dx2-chs-extended-sp3g')/'vm/nvr'/(machine+'.nvr')
    shutil.copyfile(source,vm/'nvr'/(machine+'.nvr'));(vm/'86box.cfg').write_text(config)
    cmos_patch=None
    if a.configure_drive:
        assert tag=='dx2-sp3g-cold','Drive initialization is a separate cold comparison only'
        prior=OUT/'windows'/a.cold_source/'result.json';assert prior.exists() and json.loads(prior.read_text()).get('stopped_snapshot'),'Source initialization must finish first'
        target=vm/'nvr'/(machine+'.nvr');before=target.read_bytes();data=bytearray(before);assert len(data)==128
        data[0x12]=0xf0;data[0x19]=47;data[0x1a]=0
        struct.pack_into('<HBH',data,0x1b,4390,16,65535);data[0x20]=8;struct.pack_into('<HB',data,0x21,4390,63);data[0x24:0x2d]=bytes(9)
        data[0x2e:0x30]=(sum(data[0x10:0x2e])&65535).to_bytes(2,'big');target.write_bytes(data)
        cmos_patch=dict(source_SHA256=hashlib.sha256(before).hexdigest(),output_SHA256=sha(target),geometry_CHS=[4390,16,63],changed_offsets=[i for i,(x,y) in enumerate(zip(before,data)) if x!=y],standard_checksum=data[0x2e:0x30].hex(),BIOS_acceptance_pending=True,extended_BIOS_initialized_settings_retained=True)
    plan=dict(source_checkpoint_SHA256=identity['SHA256'],clone=identity,CMOS_source=str(source),CMOS_SHA256=sha(source),machine=machine,config=config,VGA_modified=False,kernel_modified=False,loader_modified=False,ISO_modified=False,BIOS_input_experiment=tag.endswith(('-f1','-setup')))
    plan['CMOS_drive_patch']=cmos_patch
    (case/'plan.json').write_text(json.dumps(plan,indent=2))
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    import time
    try:
        until=time.monotonic()+120
        while lease is None and time.monotonic()<until:
            lease=host.acquire(tokens=1,ram_mb=384)
            if lease is None:time.sleep(1)
        if lease is None:(case/'result.json').write_text(json.dumps(dict(status='RESOURCE_WAIT_NOT_BOOT_FAILURE')));return
        run_private(vm,'perf-v59-'+label,900,300,case,tag.endswith(('-f1','-setup')))
        result=R/'reports'/('perf-v59-'+label)/'result.json';r=json.loads(result.read_text());r['BIOS_input_used']=(case/'BIOS-F1-input.json').exists();r['VGA_modified']=False;(case/'result.json').write_text(json.dumps(r,indent=2))
    finally:
        if lease:host.release(lease)
        host.close()

if __name__=='__main__':main()
