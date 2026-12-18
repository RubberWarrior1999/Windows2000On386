"""Prepare/run an isolated boot investigation, preserving the retained source disk."""
import inspect,json,struct,sys,shutil,re
from pathlib import Path
from investigate_windows_v57x import R,O,DISK,h,FAT16
from prepare_movzx_windows_v47 import locked_copy,install,NT4,digest
VM=O/'vm'
def prepare():
    VM.mkdir(exist_ok=True);disk=VM/'disk.img';boot=VM/'boot.img'
    source_boot=NT4/'vm/arith-v23-v25bool386/boot-cd-classic.img';source_hash=locked_copy(DISK,disk);boot_hash=locked_copy(source_boot,boot)
    fs=FAT16(disk);changes=[]
    try:
        for name in ['NTLDR','NTDETECT.COM']:changes.append(install(boot,'/'+name,fs.content('/'+name)))
        raw=fs.content('/WINNT.1/SYSTEM32/WINLOGON.EXE');old=R/'reports/movzx-v47/windows/486/winlogon.before';patched=R/'reports/movzx-v47/windows/486/winlogon.worker'
        if old.exists() and patched.exists() and h(raw)==digest(patched):changes.append(install(disk,'/WINNT.1/SYSTEM32/WINLOGON.EXE',old.read_bytes()))
        (O/'kernel-source.exe').write_bytes(fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE'))
    finally:fs.close()
    ini=b'[boot loader]\r\ntimeout=0\r\ndefault=multi(0)disk(0)rdisk(1)partition(1)\\WINNT.1\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(1)partition(1)\\WINNT.1="Windows 2000 recovery control" /fastdetect /sos\r\n'
    changes.append(install(boot,'/BOOT.INI',ini))
    config=(R/'reports/movzx-v47/windows/486/86box.cfg').read_text();config=config.replace('hdd_01_fn = boot.img','hdd_01_fn = '+boot.as_posix()).replace('hdd_02_fn = disk.img','hdd_02_fn = '+disk.as_posix())
    (VM/'86box.cfg').write_text(config);(VM/'nvr').mkdir(exist_ok=True)
    for source in (R/'reports/movzx-v47/windows/486/nvr').glob('*'):shutil.copyfile(source,VM/'nvr'/source.name)
    report=dict(source_disk=str(DISK),source_sha256=source_hash,source_boot=str(source_boot),source_boot_sha256=boot_hash,disk=str(disk),boot=str(boot),changes=changes,
        ISO_accessed=False,source_disk_will_not_be_attached=True)
    (O/'plan.json').write_text(json.dumps(report,indent=2));print('RECOVERY PRIVATE COPY READY',source_hash,flush=True)

def summary(data):
    from portable_arithmetic_proofs_v56 import dependency
    pe=dependency('pefile').PE(str(O/'kernel-source.exe'));exports={x.name.decode():x.address for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    u=lambda at:struct.unpack_from('<I',data,at)[0]
    def read(va,n,cr3):
        result=b''
        while n:
            pd=u(cr3+(va>>22)*4);assert pd&1
            if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=u((pd&0xfffff000)+((va>>12)&1023)*4);assert pt&1;at=(pt&0xfffff000)+(va&4095)
            amount=min(n,4096-(va&4095));result+=data[at:at+amount];assert len(result)>=amount;va+=amount;n-=amount
        return result
    result=dict(bugcheck=['0x0'],processes=[],kernel_present=False)
    for cr3 in [0x30000,*range(0x100000,0x110000,4096)]:
        for base in [0x80400000,0x804d0000]:
            try:
                head=read(base,512,cr3);assert head[:2]==b'MZ';offset=int.from_bytes(head[60:64],'little');assert read(base+offset,4,cr3)==b'PE\0\0'
                result.update(kernel_present=True,CR3=hex(cr3),kernel_base=hex(base));value=lambda va:int.from_bytes(read(va,4,cr3),'little')
                result['bugcheck']=[hex(x) for x in struct.unpack('<5I',read(base+exports['KiBugCheckData'],20,cr3))]
                ep=value(base+exports['PsInitialSystemProcess']);seen=set()
                while ep and ep not in seen and len(seen)<100:
                    seen.add(ep);assert read(ep,1,cr3)==b'\x03';name=read(ep+0x1fc,16,cr3).split(b'\0')[0].decode('ascii',errors='replace')
                    result['processes'].append(dict(name=name,pid=value(ep+0x9c),eprocess=hex(ep)));ep=value(ep+0xa0)-0xa0
                break
            except (AssertionError,ValueError,struct.error):continue
        if result['kernel_present']:break
    result['screen_text']=[data[0xb8000+y*160:0xb8000+(y+1)*160:2].decode('cp437',errors='replace').rstrip('\0 ') for y in range(25)]
    return result
def run(label,seconds,post_logon_seconds=30):
    sys.path.insert(0,str(NT4));import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    assert digest(NT4/'emulator52/86Box.exe')=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    config=(VM/'86box.cfg').read_text();memory=int(re.findall(r'^mem_size\s*=\s*(\d+)',config,re.M)[-1])<<10
    assert memory in [32<<20,64<<20,128<<20]
    source=source.replace('size=32<<20;',f'size={memory};')
    def cpu_sample(handle,guest_ram):
        probe=private.probe;matches=[]
        for base in {region.AllocationBase for region in probe.regions(handle) if region.Type==0x1000000}:
            try:
                header=probe.read(handle,base,4096)
                if header[:2]!=b'MZ':continue
                off=int.from_bytes(header[60:64],'little')
                if struct.unpack_from('<I',header,off+8)[0]==0x68fd7ef9:matches.append(base)
            except (OSError,struct.error):continue
        assert len(matches)==1
        data=probe.read(handle,matches[0]+0x419d0c0,416);u=lambda at:struct.unpack_from('<I',data,at)[0]
        linear=u(0xfc)+u(0x44)
        return dict(pc=hex(u(0x44)),oldpc=hex(u(0x48)),cs_base=hex(u(0xfc)),cr0=hex(u(0x18c)),abrt=data[0x5a],
            pc_bytes=guest_ram[linear:linear+48].hex(),BIOS_ticks=struct.unpack_from('<I',guest_ram,0x46c)[0],
            registers=dict(zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],[hex(u(x)) for x in range(0,32,4)])))
    def vga_text(handle):
        # Read only writable private allocations of our own exact emulator.
        # VGA text planes use four bytes per cell; this is device-state
        # diagnosis, never a host screenshot or GUI input.
        probe=private.probe;messages=[];read_bytes=0
        for region in probe.regions(handle):
            if region.Type!=0x20000 or region.Protect!=4 or not 0x40000<=region.RegionSize<=0x110000:continue
            if read_bytes>32<<20:break
            try:raw=probe.read(handle,region.BaseAddress,region.RegionSize)
            except OSError:continue
            read_bytes+=len(raw)
            for stride in [4,2]:
                for phase in range(stride):
                    plane=raw[phase::stride]
                    for match in re.finditer(rb'Windows 2000|NTLDR|Press F1|GRUB4DOS|could not start|CMOS checksum|Operating System',plane):
                        start=max(0,(match.start()//80-2)*80);end=min(len(plane),start+80*12)
                        chunk=plane[start:end]
                        if sum(c in [0,10,13] or 32<=c<127 for c in chunk)<len(chunk)*0.85:continue
                        messages.append(dict(stride=stride,lines=[chunk[n:n+80].decode('cp437',errors='replace').strip('\0 ') for n in range(0,len(chunk),80)]))
                        if len(messages)>=6:return messages
        return messages
    private.cpu_sample=cpu_sample
    private.vga_text=vga_text
    source=source.replace('result=summarize(data)','result=summarize(data);result["emulator_CPU"]=cpu_sample(info.hProcess,data);result["VGA_device_text"]=vga_text(info.hProcess)')
    exec(compile(source,'v57x-invisible-recovery','exec'),private.__dict__);sys.argv=[sys.argv[0],label,str(seconds)]
    family=re.findall(r'^cpu_family\s*=\s*(\S+)',config,re.M)[-1]
    private.main(vm_dir=VM,summary_fn=summary,post_logon_seconds=post_logon_seconds,cpu_label='recovery-'+family)
if __name__=='__main__':
    if sys.argv[1]=='prepare':prepare()
    else:run(sys.argv[1],int(sys.argv[2]))
