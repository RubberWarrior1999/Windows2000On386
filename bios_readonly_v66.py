"""New diagnostic floppy: BIOS geometry/EDD/CHS reads, never disk writes."""
import struct,inspect,sys,re,gzip
from v66_common import *
from prepare_movzx_windows_v47 import NT4
from dxt_timing_v64 import asm
VM=PRIVATE.parent
def build():
    storage(extra=4<<20,large=True);folder=O/'boot/bios-readonly';folder.mkdir(exist_ok=True)
    code='cli;xor ax,ax;mov ss,ax;mov sp,0x7c00;sti;cld;mov ax,0x7000;mov ds,ax;mov es,ax;xor di,di;xor eax,eax;mov cx,2048;rep stosw;mov dword ptr [0],0x66000001;'
    for index,drive in enumerate((0x80,0x81)):
        record=0x40+index*64;code+=f'mov word ptr [{record}],{drive};mov dl,{drive};mov ah,8;int 0x13;pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [{record+2}];mov [{record+4}],ax;mov [{record+6}],cx;mov [{record+8}],dx;'
        code+=f'mov dl,{drive};mov bx,0x55aa;mov ah,0x41;int 0x13;pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [{record+10}];mov [{record+12}],ax;mov [{record+14}],bx;mov [{record+16}],cx;'
        code+=f'xor ax,ax;mov es,ax;mov bx,0x9000;mov dl,{drive};xor dh,dh;mov cx,1;mov ax,0x201;int 0x13;pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [{record+18}];mov [{record+20}],ax;'
        code+=f'push ds;xor ax,ax;mov ds,ax;mov si,0x9000;mov ax,0x7000;mov es,ax;mov di,{0x200+index*0x400};mov cx,256;rep movsw;pop ds;'
        code+='mov dword ptr [0x100],0x00010010;mov dword ptr [0x104],0x00009000;mov dword ptr [0x108],63;mov dword ptr [0x10c],0;'
        code+=f'mov si,0x100;mov dl,{drive};mov ah,0x42;int 0x13;pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [{record+22}];mov [{record+24}],ax;'
        code+=f'push ds;xor ax,ax;mov ds,ax;mov si,0x9000;mov ax,0x7000;mov es,ax;mov di,{0x400+index*0x400};mov cx,256;rep movsw;pop ds;'
    code+='mov dword ptr [4],2;mov dword ptr [0],0x66d00d66;cli;end:hlt;jmp end;'
    payload=asm(code,16);assert len(payload)<=4096
    boot=asm('cli;xor ax,ax;mov ds,ax;mov es,ax;mov ss,ax;mov sp,0x7c00;sti;mov bx,0x8000;xor dx,dx;mov cx,2;mov ax,0x208;int 0x13;jc fail;.byte 0xea;.word 0x8000;.word 0;fail:cli;hlt;jmp fail',16)
    image=bytearray(1474560);image[:len(boot)]=boot;image[510:512]=b'\x55\xaa';image[512:512+len(payload)]=payload;(folder/'probe.img').write_bytes(image)
    save('boot/bios-readonly/build.json',dict(assembly=code,boot_hex=boot.hex(),payload_hex=payload.hex(),image_sha256=sha(folder/'probe.img'),BIOS_services=[2,8,0x41,0x42],disk_writes=False,decision='Does BIOS expose drive80/81 and read MBR/partition boot sector independently of NTLDR?'))
def summary(data):
    tag,count=struct.unpack_from('<II',data,0x70000);records=[]
    if tag==0x66d00d66:
        for n in range(count):
            values=struct.unpack_from('<13H',data,0x70040+n*64);names=['drive','geometry_flags','geometry_AX','geometry_CX','geometry_DX','EDD_flags','EDD_AX','EDD_BX','EDD_CX','CHS_flags','CHS_AX','read42_flags','read42_AX'];records.append(dict(zip(names,values),MBR=data[0x70200+n*0x400:0x70400+n*0x400].hex(),partition_boot=data[0x70400+n*0x400:0x70600+n*0x400].hex()))
    return dict(marker=hex(tag),records=records,bugcheck=['0x0'],processes=[])
def run(mbr=False):
    folder=O/'boot/bios-readonly';assert (O/'boot/private-repair.json').exists();storage(extra=40<<20,large=True)
    old=(VM/'86box.cfg').read_bytes();(folder/'86box.cfg.before').write_bytes(old);config=old.decode('utf-8-sig');config=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),config,flags=re.M);config=config.replace('[Floppy and CD-ROM drives]','[Floppy and CD-ROM drives]\nfdd_01_writeprot = 1\nfdd_01_fn = '+(folder/'probe.img').as_posix());(VM/'86box.cfg').write_text(config)
    original_sector=None
    if mbr:
        # The first trial proved CMOS selects C before A. Redirect only the
        # private MBR bootstrap to the existing floppy; preserve its table.
        with PRIVATE.open('r+b') as disk:
            original_sector=disk.read(512);(folder/'private-MBR.before.bin').write_bytes(original_sector)
            source=read(folder/'build.json')['assembly'].split('mov word ptr [128],129;')[0]
            # Legacy AMI BIOS has no EDD; independently read LBA63 as CHS0/1/1.
            source+='xor ax,ax;mov es,ax;mov bx,0x9000;mov dx,0x180;mov cx,1;mov ax,0x201;int 0x13;pushf;push ax;mov ax,0x7000;mov ds,ax;pop ax;pop word ptr [90];mov [92],ax;'
            source+='push ds;xor ax,ax;mov ds,ax;mov si,0x9000;mov ax,0x7000;mov es,ax;mov di,0xc00;mov cx,256;rep movsw;pop ds;mov dword ptr [4],1;mov dword ptr [0],0x66d00d66;cli;end:hlt;jmp end;'
            boot=asm(source,16);assert len(boot)<=446
            save('boot/bios-readonly/direct-MBR.json',dict(assembly=source,hex=boot.hex(),length=len(boot),disk_writes_by_guest=False))
            disk.seek(0);disk.write(boot.ljust(446,b'\0')+original_sector[446:]);disk.flush();os.fsync(disk.fileno())
    import boot_86box_private_v14 as private;private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')');exec(compile(source,'v66-private-readonly-BIOS','exec'),private.__dict__);sys.argv=['bios_readonly_v66.py','v66-bios-readonly-'+('mbr-r4' if mbr else 'r1'),'90']
    try:private.main(vm_dir=VM,summary_fn=summary,stop_when=lambda r:r['marker']=='0x66d00d66',cpu_label='am386-dx40')
    finally:
        (VM/'86box.cfg').write_bytes(old)
        if original_sector is not None:
            with PRIVATE.open('r+b') as disk:disk.seek(0);disk.write(original_sector);disk.flush();os.fsync(disk.fileno());disk.seek(0);assert disk.read(512)==original_sector
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run']);p.add_argument('--mbr',action='store_true');a=p.parse_args();build() if a.action=='build' else run(a.mbr)
