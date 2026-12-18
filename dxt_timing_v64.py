"""Same-address private ROM timing: controlled loops and real USE16 segments.

Guest copies candidate code to a dedicated low-RAM buffer before each sample.
No disk, ISO, production image or host code memory is modified.
"""
import argparse,hashlib,inspect,json,statistics,struct,sys
from pathlib import Path
from dxt_v64_common import R,OUT,dependency,read,put,sha
from diagnostic_costs_v57 import profiles
from mixed_lane_costs_v63 import FORMS
from research_dxt_lanes_v63 import sequence,symbolic,G

BENCH=OUT/'timing'
CURRENT=None


def asm(text,mode=32):
    if not text.strip():return b''
    k=dependency('keystone')
    return bytes(k.Ks(k.KS_ARCH_X86,k.KS_MODE_16 if mode==16 else k.KS_MODE_32).asm(text,0)[0])


def rawline(blob):return '.byte '+','.join(str(x) for x in blob)+';'


RESET='mov eax,0x12345678;mov ebx,0xdeadbeef;mov ecx,0x13579bdf;mov edx,0x76543210;mov esi,0x87654321;mov edi,0x10203040;'


def loop_blob(body,mode,unroll,iterations,reset,tail_fixed,capture,max_body_length):
    prefix='push eax;push edi;mov eax,0;mov ax,cs;mov edi,0x81040;mov [edi],eax;pop edi;pop eax;mov ebp,'+str(iterations)+';'
    each='mov eax,0x12345678;' if reset=='eax_each' else ''
    iteration=RESET if reset=='all_iteration' else ''
    code=prefix+'body_loop:'+iteration+(each+rawline(body))*unroll
    body_offset=len(asm(prefix,mode))+len(asm(iteration+each,mode))
    if tail_fixed:
        # A common extra jump is an instrumented diagnostic. Padding is skipped,
        # never claimed as a production optimization or counted as free cycles.
        code+='.byte 0xe9;'+('.word' if mode==16 else '.long')+' common_tail - . - '+str(2 if mode==16 else 4)+';'
        gap=(max_body_length-len(body))*unroll
        if gap:code+=rawline(bytes(gap))
        code+='common_tail:'
    if capture:
        # Deliberate v63-style observer to isolate its effect as a separate factor.
        for n,reg in enumerate(['eax','ebx','ecx','edx','esi','edi','ebp','esp']):
            if mode!=32:raise ValueError('Per-iteration observer experiment is USE32 only')
            code+=f'mov dword ptr [{0x82000+4*n}],{reg};'
        code+='pushfd;pop dword ptr [0x82020];'
    code+='dec ebp;jnz body_loop;'+rawline(bytes.fromhex('cb' if mode==16 else '66cb'))
    blob=asm(code,mode)
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_16 if mode==16 else cs.CS_MODE_32);md.detail=True
    decoded=list(md.disasm(blob,0));assert sum(i.size for i in decoded)==len(blob) or tail_fixed
    assert blob.endswith(bytes.fromhex('cb' if mode==16 else '66cb'))
    return blob,body_offset


def cases(kind):
    rows=[]
    if kind=='am386':
        specs=[]
        for u in (1,2,4,8,16):specs.append((u,0,'eax_each',False,False,'unroll'))
        for a in (4,8,12,16,20,24,28):specs.append((2,a,'eax_each',False,False,'alignment'))
        for reset in ('carry','all_iteration'):specs.append((2,0,reset,False,False,'dependency'))
        specs.append((2,0,'eax_each',True,False,'tail_position'))
        for u in (1,2):specs.append((u,0,'eax_each',False,True,'observer'))
        for u,alignment,reset,fixed,capture,factor in specs:
            for name,old,new in FORMS[:-1]:
                for control in (False,True):rows.append(dict(family=name,old=old,new=old if control else new,mode=32,unroll=u,alignment=alignment,reset=reset,tail_fixed=fixed,capture_iteration=capture,control=control,factor=factor))
    elif kind=='modes':
        for mode in (16,32):
            for width,a,b,t in [(8,'al','cl','dl'),(16,'ax','cx','dx'),(32,'eax','ecx','edx')]:
                old=sequence([('mov',t,a),('mov',a,b),('mov',b,t)],mode)
                new=sequence([('xchg',a,b),('mov',t,b)],mode)
                for u in (1,2):
                    for control in (False,True):
                        rows.append(dict(family=f'width-{width}',old=''.join(x['hex'] for x in old),new=''.join(x['hex'] for x in old if control) if control else ''.join(x['hex'] for x in new),mode=mode,unroll=u,alignment=0,reset='eax_each',tail_fixed=False,capture_iteration=False,control=control,factor='mode_width',operand_width=width))
    elif kind=='calibration':
        for case in cases('modes'):
            if case['unroll']!=2:continue
            for operations in (256,4096):rows.append(dict(case,operations=operations,factor='PIT_linearity'))
    elif kind=='pilot':
        for mode in (16,32):rows.append(dict(family='pilot-AX',old=''.join(x['hex'] for x in sequence([('mov','dx','ax'),('mov','ax','cx'),('mov','cx','dx')],mode)),new=''.join(x['hex'] for x in sequence([('xchg','ax','cx'),('mov','dx','cx')],mode)),mode=mode,unroll=2,alignment=0,reset='eax_each',tail_fixed=False,capture_iteration=False,control=False,factor='pilot'))
    else:raise ValueError(kind)
    return rows


def build(kind):
    z=dependency('z3');cs=dependency('capstone');allcases=cases(kind);batches=[]
    for offset in range(0,len(allcases),24):
        subset=allcases[offset:offset+24];label=f'{kind}-{offset//24:02d}';folder=BENCH/label;folder.mkdir(parents=True,exist_ok=True)
        entries=[];blobs=[];code_map={};blob_start=0x11000+len(subset)*16*32;cursor=blob_start
        for ci,case in enumerate(subset):
            a=symbolic(case['old'],case['mode'],z,cs);b=symbolic(case['new'],case['mode'],z,cs);solver=z.Solver();solver.add(G.different(a,b,z));assert solver.check()==z.unsat
            iterations=case.get('operations',1024)//case['unroll'];max_body=max(len(bytes.fromhex(case['old'])),len(bytes.fromhex(case['new'])))
            for block in range(16):
                variant=((block^(block>>1))&1)^(block//8)
                body=bytes.fromhex(case['new'] if variant else case['old'])
                code,bodyoff=loop_blob(body,case['mode'],case['unroll'],iterations,case['reset'],case['tail_fixed'],case['capture_iteration'],max_body)
                digest=hashlib.sha256(code).hexdigest()
                if digest not in code_map:code_map[digest]=cursor;blobs.append((cursor,code));cursor+=len(code)
                entries.append(dict(case=ci,block=block,variant=variant,mode=case['mode'],source=code_map[digest],length=len(code),entry_offset=case['alignment'],selector=0x18 if case['mode']==16 else 0x20,iterations=iterations,operations=iterations*case['unroll'],body_PC=0x20000+case['alignment']+bodyoff,blob_sha256=digest))
        assert cursor<0x1e000,('ROM table too large',cursor)
        code='cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x7f000;mov [0x81008],edx;mov dword ptr [0x81000],0x64000001;mov dword ptr [0x81004],0;'
        code+='mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;'
        code+='next_sample:mov ebx,[0x81004];shl ebx,5;add ebx,0x11000;mov [0x81020],ebx;mov esi,[ebx];mov ecx,[ebx+4];mov edi,[ebx+8];add edi,0x20000;rep movsb;'
        code+='mov eax,[ebx+8];mov edx,[ebx+12];shl edx,16;or eax,edx;mov [0x81030],eax;call clock;mov [0x81010],eax;'+RESET+'push 2;popfd;'
        code+='.byte 0x66,0xff,0x1d;.long 0x81030;'
        for n,reg in enumerate(['eax','ebx','ecx','edx','esi','edi','ebp','esp']):code+=f'mov dword ptr [{0x81200+4*n}],{reg};'
        code+='pushfd;pop dword ptr [0x81220];call clock;mov edx,[0x81010];sub edx,eax;and edx,65535;mov edi,[0x81004];shl edi,6;add edi,0x90000;mov [edi],edx;'
        code+='mov ebx,[0x81020];mov eax,[ebx+28];mov [edi+4],eax;mov eax,[ebx+24];mov [edi+8],eax;mov eax,[ebx+12];mov [edi+12],eax;'
        code+='push edi;add edi,16;mov esi,0x81200;mov ecx,9;.byte 0xf3,0xa5;pop edi;mov eax,[0x81040];mov [edi+52],eax;mov eax,[ebx+20];mov [edi+60],eax;inc dword ptr [0x81004];'
        code+=f'cmp dword ptr [0x81004],{len(entries)};jb next_sample;mov dword ptr [0x81000],0x64d00d64;stop:hlt;jmp stop;'
        code+='clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;'
        driver=asm(code);assert len(driver)<0x1000
        payload=bytearray(0xe000);payload[:len(driver)]=driver
        for n,row in enumerate(entries):
            descriptor=struct.pack('<8I',*[row[k] for k in ('source','length','entry_offset','selector','iterations','operations','case','variant')]);payload[0x1000+32*n:0x1020+32*n]=descriptor
        for at,blob in blobs:payload[at-0x10000:at-0x10000+len(blob)]=blob
        gdt=bytes.fromhex('0000000000000000ffff0000019a4000ffff00000092cf00ffff0000029a0000ffff0000029a4000')
        payload.extend(gdt)
        boot=asm(f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;',16)+bytes.fromhex('66ea000000000800')
        rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',len(gdt)-1,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
        for profile in profiles():
            vm=folder/profile['name'];bios=vm/'roms/machines'/profile['machine'];bios.mkdir(parents=True,exist_ok=True)
            name='ASUS_ISA-386C_BIOS.bin' if profile['machine']=='asus386' else 'PCI-I-486SP3G_0306.001 (Beta).bin'
            (bios/name).write_bytes(bytes(rom)*(1 if profile['machine']=='asus386' else 2))
            (vm/'86box.cfg').write_text(f"[General]\nconfirm_exit = 0\nvid_renderer = qt_software\nsound_gain = -100\n[Machine]\nmachine = {profile['machine']}\ncpu_family = {profile['family']}\ncpu_speed = {profile['speed']}\ncpu_multi = {profile['multi']}\nfpu_type = {profile['fpu']}\ncpu_use_dynarec = 0\nmem_size = 32768\ntime_sync = disabled\n[Video]\ngfxcard = vga\n[Input devices]\nmouse_type = none\n[Storage controllers]\nhdc_1 = none\n")
        put(f'timing/{label}/manifest.json',dict(cases=subset,records=entries,driver_hex=driver.hex(),GDT=gdt.hex(),rom_sha256=hashlib.sha256(rom).hexdigest(),code_start=0x20000,samples_per_pair=16,
            design='Same code-buffer address, code copied before clock, actual 16/32-bit code segments; 32-bit flat SS; far call/return use 16-bit offsets. Entire loop/call and setup timed.',PIT_Hz=1193182,physical_hardware=False))
        batches.append(label);print('Built',label,len(subset),'cases',len(entries),'records',flush=True)
    put(f'timing/{kind}-batches.json',batches)


def summarize(data):
    marker,count,signature=struct.unpack_from('<3I',data,0x81000);rows=[]
    if marker==0x64d00d64:
        manifest=read(CURRENT/'manifest.json');assert count==len(manifest['records'])
        for n,meta in enumerate(manifest['records']):
            values=struct.unpack_from('<16I',data,0x90000+64*n)
            assert values[1]==meta['variant'] and values[2]==meta['case'] and values[3]==meta['selector'] and values[13]==meta['selector'] and values[15]==meta['operations']
            assert values[11]==0x7f000,'Far return did not restore full ESP'
            rows.append(dict(meta,ticks=values[0],state=values[4:13],observed_CS=values[13]))
    return dict(bugcheck=['0x0'],benchmark_marker=hex(marker),completed_records=count,reset_EDX_signature=hex(signature),records=rows,processes=[])


def run(batch,cpu,tag):
    global CURRENT
    assert batch.replace('-','').isalnum() and tag.isalnum()
    CURRENT=BENCH/batch
    from validate_movzx_boundary_v46 import NT4
    import boot_86box_private_v14 as private
    private.ROOT=R
    code=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    code=code.replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,','            if not candidates:continue\n            assert len(candidates)==1,')
    exec(compile(code,'v64-private-ROM','exec'),private.__dict__)
    sys.argv=[sys.argv[0],f'dxt-v64-{batch}-{cpu}-{tag}','90']
    private.main(vm_dir=CURRENT/cpu,summary_fn=summarize,stop_when=lambda r:r['benchmark_marker']=='0x64d00d64',cpu_label=cpu)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run']);p.add_argument('--kind',choices=['pilot','am386','modes','calibration']);p.add_argument('--batch');p.add_argument('--cpu',choices=[x['name'] for x in profiles()]);p.add_argument('--tag',default='r1');a=p.parse_args()
    build(a.kind) if a.action=='build' else run(a.batch,a.cpu,a.tag)
