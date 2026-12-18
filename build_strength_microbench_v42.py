"""Protected-mode 386 bare-metal PIT benchmark; no Windows/production disk."""
import json,struct,shutil,sys
from pathlib import Path
import direct_386_backend as d
from keystone import Ks,KS_ARCH_X86,KS_MODE_16,KS_MODE_32

R=d.R;O=R/'reports/strength-v42'/('microbench-exchange' if '--exchange' in sys.argv else 'microbench-encoding' if '--encoding' in sys.argv else 'microbench-call' if '--call' in sys.argv else 'microbench-inline' if '--inline' in sys.argv else 'microbench-wide' if '--wide' in sys.argv else 'microbench-rom' if '--rom-start' in sys.argv else 'microbench');VM=O/'vm';MAGIC=0x4d323442
CASES=[('empty',''),('shl1','shl eax,1'),('add_double','add eax,eax'),('imul2','imul eax,eax,2'),('lea2','lea eax,[eax+eax]'),
 ('imul3','imul eax,eax,3'),('lea3','lea eax,[eax+eax*2]'),('imul4','imul eax,eax,4'),('shl2','shl eax,2'),
 ('imul5','imul eax,eax,5'),('lea5','lea eax,[eax+eax*4]'),('imul8','imul eax,eax,8'),('shl3','shl eax,3'),
 ('imul9','imul eax,eax,9'),('lea9','lea eax,[eax+eax*8]')]


def main():
    O.mkdir(exist_ok=True);assert not (O/'plan.json').exists();VM.mkdir(exist_ok=True);(VM/'nvr').mkdir(exist_ok=True)
    repeats=9;iterations=256;unroll=16;seed=0x12345678;pm=0x10100
    expected={name:(seed*(1 if name=='empty' else 2 if name in ('shl1','add_double','imul2','lea2') else int(''.join(c for c in name if c.isdigit())) if not name.startswith('shl') else 1<<int(name[3:])))&0xffffffff for name,op in CASES}
    if '--wide' in sys.argv:
        import synthesize_arithmetic_v42 as synth
        for factor in (0,1,-1,16,32,64,128,256,512,1024,4096,65536,7,13,25,160,320,640,768):
            original=f'imul_{factor}';CASES.append((original,f'imul eax,ebx,{factor}'));expected[original]=(seed*factor)&0xffffffff
            recipes=synth.synthesize(factor,'eax','ebx',max_bytes=6)
            # Factor 1's MOV does not preserve IMUL CF/OF; this is a speed
            # microbenchmark, never independent patch authority.
            if recipes:
                best=min(recipes,key=lambda r:(r['operations']!=1,r['cycles_80386'],r['size']))
                name=f'alt_{factor}';CASES.append((name,';'.join(best['asm'])));expected[name]=(seed*factor)&0xffffffff
    if '--inline' in sys.argv:
        CASES.extend([('bswap_tail_inline','xchg al,ah;rol eax,16;xchg al,ah;shr eax,8'),('bswap_tail_outlined','OUTLINED_SWAP')])
        swapped=int.from_bytes(seed.to_bytes(4,'little'),'big')>>8
        expected.update(bswap_tail_inline=swapped,bswap_tail_outlined=swapped)
    if '--call' in sys.argv:
        CASES.extend([('call_nop','CALL_NOP'),('addr_call','ADDR_CALL')]);expected.update(call_nop=seed,addr_call=seed)
    if '--encoding' in sys.argv:
        for name in ('old_ds_add','new_disp_add','old_ds_add_nop','new_sib_disp_add'):
            CASES.append((name,name.upper()));expected[name]=seed
    if '--exchange' in sys.argv:
        for name in ('exchange_old','exchange_new'):
            CASES.append((name,name.upper()));expected[name]=seed
    asm=['mov ax,0x10','mov ds,ax','mov es,ax','mov ss,ax','mov esp,0x90000','cld',
         f'mov dword ptr [0x6000],{MAGIC}','mov dword ptr [0x6004],1',f'mov dword ptr [0x6008],{len(CASES)}',
         f'mov dword ptr [0x600c],{repeats}',f'mov dword ptr [0x6010],{iterations*unroll}',
         'in al,0x61','and al,0xfd','or al,1','out 0x61,al','mov edi,0x6040',f'mov ebx,{seed}',f'mov esi,{repeats}','outer:']
    for i,(name,op) in enumerate(CASES):asm += [f'call case{i}','add edi,16']
    asm+=['dec esi','jnz outer','mov dword ptr [0x6004],0x454e4f44','stop:','cli','hlt','jmp stop']
    auxiliary=[]
    for i,(name,op) in enumerate(CASES):
        asm += [f'case{i}:',f'mov dword ptr [edi],{i}','mov [edi+4],esi','mov al,0xb0','out 0x43,al','xor eax,eax','out 0x42,al','out 0x42,al',f'mov ecx,{iterations}',f'loop{i}:']
        for slot in range(unroll):
            asm.append(f'mov eax,{seed}')
            if op=='OUTLINED_SWAP':
                asm += [f'jmp helper_{i}_{slot}',f'resume_{i}_{slot}:']
                auxiliary += [f'helper_{i}_{slot}:','xchg al,ah','rol eax,16','xchg al,ah','shr eax,8',f'jmp resume_{i}_{slot}']
            elif op=='CALL_NOP':asm+=['call bare_return','nop']
            elif op=='ADDR_CALL':asm+=['.byte 0x67','call bare_return']
            elif op in ('OLD_DS_ADD','NEW_DISP_ADD','OLD_DS_ADD_NOP','NEW_SIB_DISP_ADD'):
                asm+=['mov ebx,0x5000',{'OLD_DS_ADD':'.byte 0xf0,0x3e,0x01,0x03','NEW_DISP_ADD':'.byte 0xf0,0x01,0x43,0',
                    'OLD_DS_ADD_NOP':'.byte 0xf0,0x3e,0x01,0x03,0x90','NEW_SIB_DISP_ADD':'.byte 0xf0,0x01,0x44,0x23,0'}[op]]
            elif op in ('EXCHANGE_OLD','EXCHANGE_NEW'):asm+=['push ecx','push eax','push 0x5000',f'call {op.lower()}','pop ecx']
            elif op:asm.append(op)
        asm += ['dec ecx',f'jnz loop{i}','mov [edi+12],eax','mov al,0x80','out 0x43,al',
                'in al,0x42','mov dl,al','in al,0x42','mov dh,al','movzx eax,dx','neg ax','movzx eax,ax','mov [edi+8],eax','ret']
    if auxiliary:asm+=['nop']*512+auxiliary  # Unreachable spacing keeps near JMPs, as in the actual v41 helpers.
    if '--call' in sys.argv:asm+=['bare_return:','ret']
    if '--exchange' in sys.argv:
        for name,new in [('exchange_old',False),('exchange_new',True)]:
            asm += [name+':','mov ecx,[esp+4]','mov edx,[esp+8]','mov eax,edx',
                '.byte 0xf0,0x87,0x41,0' if new else '.byte 0xf0,0x87,0x01','cmp eax,eax']
            if not new:asm+=['nop']
            asm+=['ret 8']
    code=d.asm(';'.join(asm),pm);assert len(code)+0x100<=(0xd000 if '--rom-start' in sys.argv else 17*512)
    # Real-mode stage, GDT and a far jump into a flat 32-bit code segment.
    stage=bytearray(0x100)+code
    setup=['cli','push cs','pop ds','lgdt [0x80]','mov eax,cr0','or eax,1','mov cr0,eax']
    prefix=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(';'.join(setup),addr=0)[0])+b'\x66\xea'+struct.pack('<IH',pm,8)
    stage[:len(prefix)]=prefix;struct.pack_into('<HI',stage,0x80,23,0x10088)
    stage[0x88:0xa0]=bytes(8)+bytes.fromhex('ffff0000009acf00')+bytes.fromhex('ffff00000092cf00')
    bootasm='cli; xor ax,ax; mov ds,ax; mov ss,ax; mov sp,0x7c00; sti; mov ax,0x1000; mov es,ax; xor bx,bx; mov ax,0x0211; xor ch,ch; mov cl,2; xor dh,dh; xor dl,dl; int 0x13; jc fail'
    # DL is deliberately drive A; this isolated VM boots only this floppy.
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm+'; jmp transfer; fail: cli; hlt; jmp fail; transfer:',addr=0x7c00)[0])+b'\xea\x00\x00\x00\x10'
    sector=boot.ljust(510,b'\0')+b'\x55\xaa';image=(sector+stage.ljust(17*512,b'\0')).ljust(1474560,b'\0')
    disk=VM/'bench.img';disk.write_bytes(image)
    nvr=R/'vm/windows2000-386-v26/nvr/c747.nvr';assert nvr.exists();shutil.copyfile(nvr,VM/'nvr/c747.nvr')
    cfg=f'''[General]
confirm_exit = 0
confirm_reset = 0
vid_renderer = qt_software
sound_gain = -100

[Machine]
cpu_family = am386dx
cpu_multi = 1
cpu_speed = 40000000
cpu_use_dynarec = 0
fpu_type = 387
machine = c747
mem_size = 32768
time_sync = disabled

[Video]
gfxcard = cl_gd5434_isa

[Input devices]
keyboard_type = keyboard_ps2
mouse_type = none

[Floppy and CD-ROM drives]
fdd_01_type = 35_2hd
fdd_02_type = none
fdd_01_fn = {disk.as_posix()}
'''
    (VM/'86box.cfg').write_text(cfg);(O/'global.cfg').write_text('[Emulator]\nvmm_disabled = 1\nconfirm_exit = 0\nconfirm_reset = 0\n')
    meta=dict(cases=[dict(id=i,name=name,asm=op,expected_result=expected[name]) for i,(name,op) in enumerate(CASES)],seed=seed,repeats=repeats,iterations=iterations,unroll=unroll,
        operations_per_sample=iterations*unroll,CPU='Am386DX',MHz=40,dynarec=False,machine='c747',RAM_MiB=32,protected_mode_32bit=True,
        PIT_Hz=1193182,magic=MAGIC,results_physical=0x6000,record_physical=0x6040,floppy=str(disk),floppy_sha256=d.sha(image),
        config=str(VM/'86box.cfg'),vm=str(VM),exe=str(R/'emulator52/86Box.exe'),exe_sha256=d.sha((R/'emulator52/86Box.exe').read_bytes()),
        roms=str(R.parent/'nt4-386-audit/emulator52/roms'),scope='Bare-metal scalar microbenchmarks, not Windows application or desktop measurements',production_disk_used=False)
    if '--inline' in sys.argv:meta.update(inline_layout_hypothetical=True,source='v41 WIN32K register-only BSWAP+SHR tail body',production_helper_reintegrated=False,spacing_bytes_unreachable=True)
    if '--rom-start' in sys.argv:
        # Synthetic benchmark firmware starts the same code without BIOS POST
        # prompts. Only this disposable ROM tree is changed, never a real ROM.
        romroot=O/'roms';rom=(romroot/'machines/c747/486-C747 Tandon.BIN');rom.parent.mkdir(parents=True)
        reset=f'cli; cld; push cs; pop ds; mov ax,0x1000; mov es,ax; mov si,0x1000; xor di,di; mov cx,{(len(stage)+1)//2}; rep movsw'
        rc=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(reset,addr=0)[0])+b'\xea\x00\x00\x00\x10'
        firmware=bytearray(b'\xff'*65536);firmware[:len(rc)]=rc;firmware[0x1000:0x1000+len(stage)]=stage;firmware[0xfff0:0xfff5]=b'\xea\x00\x00\x00\xf0';rom.write_bytes(firmware)
        video=romroot/'video/cirruslogic/gd5434.BIN';video.parent.mkdir(parents=True);shutil.copyfile(Path(meta['roms'])/'video/cirruslogic/gd5434.BIN',video)
        meta.update(roms=str(romroot),synthetic_benchmark_firmware=True,firmware_sha256=d.sha(firmware),BIOS_POST_bypassed=True)
    (O/'plan.json').write_text(json.dumps(meta,indent=2)+'\n');(O/'program.asm').write_text('\n'.join(asm)+'\n')
    print('Built',str(disk),'protected code bytes',len(code),'samples',len(CASES)*repeats,flush=True)


if __name__=='__main__':main()
