"""Fresh, hash-bound clones only; never activate the private 86Box desktop."""
import argparse,hashlib,json,re,shutil,sys,time,struct
import recover_windows_v57x as rec
from investigate_boot_v58 import OUT
sys.path.insert(0,str(rec.O.parent/'infrastructure'))
from host_resources import Host
from guarded_clone_v58 import copy as guarded_copy
PROFILES={
 'dx2':('4dps','i486dx2',66666666,2,'internal',131072),
 'dx4':('4dps','idx4',100000000,3,'internal',131072),
 'am5x86':('4dps','am5x86',133333333,4,'internal',131072),
 'am386':('asus386','am386dx',40000000,1,'387',32768),
 'control':('m5ata','winchip2a',233333333,3.5,'internal',131072)}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('profile',choices=PROFILES);ap.add_argument('--seconds',type=int,default=420);ap.add_argument('--post-seconds',type=int,default=180);ap.add_argument('--tag',default='direct');ap.add_argument('--probe');ap.add_argument('--prepared',action='store_true');ap.add_argument('--prepare-only',action='store_true');ap.add_argument('--chs',action='store_true');ap.add_argument('--generic-vga',action='store_true');ap.add_argument('--cmos-single',action='store_true');ap.add_argument('--reuse-archived');args=ap.parse_args()
    if args.prepared:
        case=OUT/'windows'/(args.profile+'-'+args.tag);vm=case/'vm';plan=json.loads((case/'plan.json').read_text())
        assert (vm/'86box.cfg').read_text()==plan['config']
        label='v58-'+args.profile+'-'+args.tag+'-retry';run(case,vm,label,args.seconds,args.post_seconds);return
    machine,family,speed,multi,fpu,mem=PROFILES[args.profile]
    if 'ami471' in args.tag:
        assert args.profile in ['dx2','dx4','am5x86'];machine='ami471'
    if 'sp3g' in args.tag:
        assert args.profile in ['dx2','dx4','am5x86'];machine='486sp3g'
    case=OUT/'windows'/(args.profile+'-'+args.tag);case.mkdir(parents=True,exist_ok=False);vm=case/'vm';vm.mkdir()
    base=OUT/('chs-extended-checkpoint' if args.tag.startswith('chs-extended') else 'chs-checkpoint') if args.chs else rec.O/'native-functional-baseline'
    checkpoint=json.loads((base/('manifest.json' if args.chs else 'checkpoint.json')).read_text())
    if args.chs:checkpoint['disk_sha256']=checkpoint['sha256']
    if shutil.disk_usage(case).free<(0 if args.reuse_archived else (base/'disk.img').stat().st_size)+(2<<30):raise OSError('HOST_STORAGE_BUDGET: clone plus 2 GiB reserve unavailable; no VM started')
    donor=OUT/'windows'/args.reuse_archived/'vm/disk.img' if args.reuse_archived else None
    digest=guarded_copy(base/'disk.img',vm/'disk.img',reuse_from=donor);assert digest==checkpoint['disk_sha256'];shutil.copytree(base/'nvr',vm/'nvr')
    if machine=='4dps':
        for p in (rec.R.parent/'xp486-cpuid/vm/86box52-dx2-v3/nvr').glob('4dps.*'):shutil.copyfile(p,vm/'nvr'/p.name)
    if machine=='ami471':shutil.copyfile(vm/'nvr/asus386.nvr',vm/'nvr/ami471.nvr')
    if machine=='486sp3g':shutil.copyfile(rec.R/'reports/movzx-v47/windows/486/nvr/486sp3g.nvr',vm/'nvr/486sp3g.nvr')
    cmos=None
    if args.cmos_single:
        assert machine in ['asus386','4dps','ami471','486sp3g'];path=vm/'nvr'/(machine+'.nvr');before=path.read_bytes();data=bytearray(before);assert len(data)>=128
        data[0x12]=0xf0;data[0x19]=47;data[0x1a]=0
        struct.pack_into('<HBH',data,0x1b,4390,16,65535);data[0x20]=8;struct.pack_into('<HB',data,0x21,4390,63);data[0x24:0x2d]=bytes(9)
        data[0x2e:0x30]=(sum(data[0x10:0x2e])&65535).to_bytes(2,'big');path.write_bytes(data)
        cmos=dict(path=str(path),before_sha256=hashlib.sha256(before).hexdigest(),after_sha256=hashlib.sha256(data).hexdigest(),primary='user type47, 4390/16/63',secondary='absent',changed_offsets=[i for i,(a,b) in enumerate(zip(before,data)) if a!=b],BIOS_acceptance_pending=True)
    config=(base/'86box.cfg').read_text()
    for key,value in dict(machine=machine,cpu_family=family,cpu_speed=speed,cpu_multi=multi,cpu_use_dynarec=1 if args.profile=='control' else 0,fpu_type=fpu,mem_size=mem).items():
        config=re.sub(r'^'+key+r'\s*=.*$',key+' = '+str(value),config,flags=re.M)
    if args.generic_vga:config=re.sub(r'^gfxcard\s*=.*$','gfxcard = vga',config,flags=re.M)
    if machine in ['asus386','ami471'] or args.tag.endswith('-isa'):config+='\n[Storage controllers]\nhdc_1 = ide_isa_2ch\n'
    assert '.iso' not in config.lower();(vm/'86box.cfg').write_text(config)
    vga=rec.O/'engquery/vga.dll';assert hashlib.sha256(vga.read_bytes()).hexdigest()=='7489421f85d70249d1f427e627e4f73d7594a0b01847aa33907fd0f65f77952e'
    fs=rec.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    probe=rec.Path(args.probe) if args.probe else rec.O/'engquery/graphics-probe.exe'
    changes=[rec.install(vm/'disk.img','/WINNT.1/SYSTEM32/VGA.DLL',vga.read_bytes()),rec.install(vm/'disk.img',startup,probe.read_bytes())]
    (case/'plan.json').write_text(json.dumps(dict(source_checkpoint_sha256=digest,changes=changes,config=config,config_sha256=hashlib.sha256(config.encode()).hexdigest(),CMOS=cmos,private_desktop=True,loader_unchanged=True,strict_unchanged=True,ISO_attached=False),indent=2))
    if machine=='486sp3g':
        rom=rec.NT4/'emulator52/roms/machines/486sp3g/PCI-I-486SP3G_0306.001 (Beta).bin'
        (case/'platform.json').write_text(json.dumps(dict(board=machine,BIOS=str(rom),BIOS_SHA256=hashlib.sha256(rom.read_bytes()).hexdigest(),NVR_source=str(rec.R/'reports/movzx-v47/windows/486/nvr/486sp3g.nvr'),NVR_source_SHA256=hashlib.sha256((rec.R/'reports/movzx-v47/windows/486/nvr/486sp3g.nvr').read_bytes()).hexdigest(),chipset='Intel 420ZX',PCI_configuration_type=2,onboard_IDE='ide_isa_device, pc87332 primary',extra_ISA_controller_added=False),indent=2))
    if args.prepare_only:print('PREPARED ONLY; VM NOT STARTED',str(case),flush=True);return
    run(case,vm,'v58-'+args.profile+'-'+args.tag,args.seconds,args.post_seconds)

def run(case,vm,label,seconds,post_seconds):
    host=Host(rec.R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None;deadline=time.monotonic()+120
    try:
        while lease is None and time.monotonic()<deadline:
            lease=host.acquire(tokens=1,ram_mb=384)
            if lease is None:time.sleep(1)
        if lease is None:
            (case/'result.json').write_text(json.dumps(dict(status='RESOURCE_WAIT_NOT_BOOT_FAILURE')));return
        rec.VM=vm
        from runtime_harness_v58 import run as private_run
        try:private_run(vm,label,seconds,post_logon_seconds=post_seconds)
        finally:
            rp=rec.R/'reports'/label/'result.json'
            if rp.exists():
                result=json.loads(rp.read_text());result['classification']='HARNESS_ERROR' if 'error' in result or result.get('started') is False else 'WINDOWS_BUGCHECK' if result.get('bugcheck',['0x0'])[0]!='0x0' else 'EXPLORER_OBSERVED_PENDING_GRAPHICS' if any(p['name'].lower()=='explorer.exe' for p in result.get('processes',[])) else 'BOOT_TIMEOUT_NOT_CERTIFIED'
                fs=rec.FAT16(vm/'disk.img')
                try:result['guest_logs']={p:fs.content(p).decode(errors='replace') for p in ['/B57GDI.TXT','/B58GDI.TXT'] if p in fs.files}
                finally:fs.close()
                result['production_promoted']=False;(case/'result.json').write_text(json.dumps(result,indent=2))
    finally:
        if lease:host.release(lease)
        host.close()

if __name__=='__main__':main()
