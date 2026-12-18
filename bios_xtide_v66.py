"""Existing XTIDE ROM + same ISA IDE bus; read high-LBA boot data only."""
import inspect,re,struct,sys,gzip,argparse
from v66_common import *
from prepare_movzx_windows_v47 import FAT16,NT4
from dxt_timing_v64 import asm
from boot_profiles_v58 import Host

CASE=O/'boot/XTIDE-high-LBA'

def summary(data):
    marker=struct.unpack_from('<I',data,0x70000)[0]
    return dict(bugcheck=['0x0'],processes=[],marker=hex(marker),words=list(struct.unpack_from('<20H',data,0x70040)),high_EDD=data[0x70400:0x70600].hex(),high_CHS=data[0x70c00:0x70e00].hex())

def main():
    global CASE
    parser=argparse.ArgumentParser();parser.add_argument('--drive',type=lambda x:int(x,0),default=0x80);parser.add_argument('--tag',default='XTIDE-high-LBA');args=parser.parse_args();assert args.drive in (0x80,0x81) and args.tag.replace('-','').isalnum();CASE=O/'boot'/args.tag
    storage(extra=40<<20,large=True);CASE.mkdir(exist_ok=False);fs=FAT16(PRIVATE)
    try:
        file='/WINNT.1/SYSTEM32/NTOSKRNL.EXE';cluster=fs.files[file]['cluster'];lba=(fs.dataat+(cluster-2)*fs.bps*fs.spc)//512;expected=fs.read(lba*512,512);assert lba>=1024*16*63
    finally:fs.close()
    source=read(O/'boot/bios-readonly/build.json')['assembly'].split('mov word ptr [128],129;')[0].replace('mov dword ptr [0x108],63;',f'mov dword ptr [0x108],{lba};').replace('mov word ptr [64],128;',f'mov word ptr [64],{args.drive};').replace('mov dl,128;',f'mov dl,{args.drive};')
    # Convert the same high LBA using geometry returned by this firmware.
    # AH08 CX contains cylinder bits too; only its low6 bits are SPT.
    source+=f'movzx ecx,word ptr [70];and ecx,63;movzx ebx,byte ptr [73];inc ebx;mov eax,{lba};xor edx,edx;div ecx;inc edx;mov [96],dx;xor edx,edx;div ebx;mov [100],eax;cmp eax,1023;ja outofrange;mov dh,dl;mov dl,{args.drive};mov cl,byte ptr [96];mov ch,al;and ah,3;shl ah,6;or cl,ah;xor ax,ax;mov es,ax;mov bx,0x9000;mov ax,0x201;int 0x13;jmp status;outofrange:mov ax,0x6601;stc;status:pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [90];mov [92],ax;'
    source+='push ds;xor ax,ax;mov ds,ax;mov si,0x9000;mov ax,0x7000;mov es,ax;mov di,0xc00;mov cx,256;rep movsw;pop ds;mov dword ptr [4],1;mov dword ptr [0],0x66d00d66;cli;end:hlt;jmp end;'
    code=asm(source,16);assert len(code)<=446,len(code);vm=PRIVATE.parent;oldcfg=(vm/'86box.cfg').read_bytes();cfg=oldcfg.decode('utf-8-sig');cfg=re.sub(r'^hdc_1\s*=.*$','hdc_1 = xtide_at',cfg,flags=re.M);cfg=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),cfg,flags=re.M);assert 'hdc_1 = xtide_at' in cfg
    (CASE/'86box.cfg.before').write_bytes(oldcfg);(CASE/'86box.cfg.test').write_text(cfg);(vm/'86box.cfg').write_text(cfg)
    rom=NT4/'emulator52/roms/hdd/xtide/ide_at.bin';assert rom.is_file() and rom.stat().st_size==8192
    with PRIVATE.open('r+b') as disk:original=disk.read(512);(CASE/'MBR.before.bin').write_bytes(original);disk.seek(0);disk.write(code.ljust(446,b'\0')+original[446:]);disk.flush();os.fsync(disk.fileno())
    save(f'boot/{args.tag}/input.json',dict(drive=args.drive,LBA=lba,expected_sector_SHA256=hashlib.sha256(expected).hexdigest(),read_file=file,assembly=source,code_bytes=len(code),ROM=str(rom),ROM_SHA256=sha(rom),configuration=cfg,temporary_MBR_only=True,protection_disabled=False,original_IDE_channels=2,XTIDE_AT_IDE_channels=2,new_media_downloaded=False))
    label='v66-'+args.tag
    import boot_86box_private_v14 as private;private.ROOT=R;text=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')');exec(compile(text,'v66-XTIDE-readonly-BIOS','exec'),private.__dict__);sys.argv=[sys.argv[0],label,'120'];host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    try:
        lease=host.acquire(tokens=1,ram_mb=384);assert lease,'Shared host resources unavailable';private.main(vm_dir=vm,summary_fn=summary,stop_when=lambda r:r['marker']=='0x66d00d66',cpu_label='am386-dx40-XTIDE')
    finally:
        with PRIVATE.open('r+b') as disk:disk.seek(0);disk.write(original);disk.flush();os.fsync(disk.fileno())
        if lease:host.release(lease)
        host.close()
    result=read(R/'reports'/label/'result.json');assert result['marker']=='0x66d00d66';words=result['words'];EDD_ok=not words[11]&1 and bytes.fromhex(result['high_EDD'])==expected;CHS_ok=not words[13]&1 and bytes.fromhex(result['high_CHS'])==expected
    save(f'boot/{args.tag}/result.json',dict(raw=result,high_EDD_exact=EDD_ok,high_CHS_exact=CHS_ok,high_access_passed=EDD_ok or CHS_ok,MBR_restored=True,boot_drive80_access_confirmed=args.drive==0x80 and (EDD_ok or CHS_ok)))
    if not (EDD_ok or CHS_ok):(vm/'86box.cfg').write_bytes(oldcfg)
    p=R/'reports'/label/'guest-ram.bin'
    if p.exists():raw=p.read_bytes();out=p.with_suffix('.bin.gz');out.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(out.read_bytes())==raw;p.unlink()
    print('XTIDE high-sector EDD',EDD_ok,'CHS',CHS_ok,'words',words,flush=True)

if __name__=='__main__':main()
