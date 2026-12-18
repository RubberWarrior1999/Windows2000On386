"""Whole CPU probe CALL/RET/LOOP timing with IRQ-extended32-bit PIT clock."""
import inspect,json,statistics,struct,sys
import performance_v57 as p
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=p.O/'diagnostic-costs';STATE=0x80000;WRAPS=0x82000
EXPERIMENTAL160=dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal')
def profiles():
    if not any(r['name']==EXPERIMENTAL160['name'] for r in b.PROFILES):b.PROFILES+=[EXPERIMENTAL160]
    return b.PROFILES
def build():
    b.BENCH=OUT;b.CASES=[];profiles();b.build()
    variants=p.read(p.O/'diagnostic-variants.json')['variants'];records=[]
    code=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;
    mov [{STATE+8}],edx;mov dword ptr [{STATE}],0x57000001;mov dword ptr [{STATE+4}],0;
    mov eax,fatal;call vector;mov edi,0x60000;mov ecx,256;idtloop:mov [edi],eax;mov [edi+4],edx;add edi,8;loop idtloop;
    mov eax,timer;call vector;mov [0x60100],eax;mov [0x60104],edx;lidt [idtr];
    mov al,0x11;out 0x20,al;out 0xa0,al;mov al,0x20;out 0x21,al;mov al,0x28;out 0xa1,al;
    mov al,4;out 0x21,al;mov al,2;out 0xa1,al;mov al,1;out 0x21,al;out 0xa1,al;
    mov al,0xfe;out 0x21,al;mov al,0xff;out 0xa1,al;mov dword ptr [{WRAPS}],0;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;sti;'''
    for group in range(8):
        order=[0,1,2,3,4] if group%2==0 else [4,3,2,1,0]
        for variant in order:
            n=len(records);out=STATE+0x100+n*64;calls=256 if variant in [1,3] else 1
            code+=f'''call clock;mov [0x82004],eax;mov eax,[{WRAPS}];mov [0x82008],eax;
            mov eax,0x12345678;mov ecx,0x87654321;mov edx,0xfedcba98;mov ebx,0xdeadbeef;mov ebp,0x13579bdf;mov edi,0x2468ace0;mov esi,{calls};loop{n}:
            call function{variant};'''
            for k,reg in enumerate(['eax','ecx','edx','ebx','esp','ebp','esi','edi']):code+=f'mov [{out+16+4*k}],{reg};'
            code+=f'''pushfd;pop dword ptr [{out+48}];dec esi;jnz loop{n};call clock;sub eax,[0x82004];mov [{out}],eax;
            mov eax,[{WRAPS}];sub eax,[0x82008];mov [{out+4}],eax;mov dword ptr [{out+8}],{calls};mov dword ptr [{out+12}],{variant};inc dword ptr [{STATE+4}];'''
            records.append(dict(index=n,group=group,variant=variant,name=variants[variant]['name'] if variant<4 else 'CLOCK_CONTROL',calls=calls,address=out))
    code+=f'''cli;mov dword ptr [{STATE}],0x57d00d57;stop:hlt;jmp stop;
    fatal:cli;mov dword ptr [{STATE}],0x57badbad;hlt;jmp fatal;
    vector:mov edx,eax;and eax,65535;or eax,0x80000;and edx,0xffff0000;or edx,0x8e00;ret;
    timer:push eax;inc dword ptr [{WRAPS}];mov al,0x20;out 0x20,al;pop eax;iretd;
    clock:pushfd;cli;push ecx;push edx;push ebx;
    clockretry:mov al,0x0a;out 0x20,al;in al,0x20;and al,1;movzx ebx,al;
    xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx edx,ax;
    mov al,0x0a;out 0x20,al;in al,0x20;and al,1;movzx eax,al;cmp eax,ebx;jne clockretry;
    mov eax,[{WRAPS}];test ebx,ebx;jz no_pending;cmp edx,32768;jb no_pending;inc eax;
    no_pending:shl eax,16;neg edx;and edx,65535;or eax,edx;pop ebx;pop edx;pop ecx;popfd;ret;
    idtr:.word 2047;.long 0x60000;'''
    for i,variant in enumerate(variants):
        code+='.balign 16,0;'+'.byte '+','.join(['0']*15)+';function'+str(i)+':.byte '+','.join(str(x) for x in bytes.fromhex(variant['raw']))+';'
    code+='function4:mov ecx,20000;control_loop:add eax,1;dec ecx;jnz control_loop;ret;'
    blob=p.asm(code,0x10000);assert len(blob)<0xe000
    for profile in profiles():
        path=next((OUT/profile['name']/'roms/machines'/profile['machine']).glob('*.bin'));rom=bytearray(path.read_bytes()[:65536]);rom[0x1000:0x1000+len(blob)]=blob
        path.write_bytes(bytes(rom) if profile['machine']=='asus386' else bytes(rom)*2)
    p.dump(OUT/'manifest.json',dict(records=records,assembly=code,profiles=profiles(),payload_size=len(blob),
        timer='PIT1193182Hz, channel0 mode2 divisor65536, IRQ0 software epoch, pending IRQ correction and retry under CLI',
        includes='Whole outer function, all inner CALL/RET, PUSH/POP CX and LOOP; identical endpoint capture and driver overhead per call.',
        IRQ0_enabled=True,IRQ0_handler_overhead_included=True,physical_CPU_measurement=False,source_variants=variants))
    print('V57 WHOLE DIAGNOSTIC PIT ROM BUILT',len(blob),len(records),'records,32-bit timer')
def summary(data):
    marker,count,signature=struct.unpack_from('<III',data,STATE);rows=[]
    if marker==0x57d00d57:
        for row in p.read(OUT/'manifest.json')['records']:
            values=struct.unpack_from('<13I',data,row['address']);assert values[2:4]==(row['calls'],row['variant'])
            rows.append(dict(row,ticks32=values[0],IRQs=values[1],endpoint=dict(zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi','EFLAGS'],map(hex,values[4:13])))))
    return dict(bugcheck=['0x0'],processes=[],benchmark_marker=hex(marker),completed_records=count,reset_EDX_signature=hex(signature),records=rows)
def run(name):
    import boot_86box_private_v14 as private
    private.ROOT=p.R;text=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(text,'v57-whole-diagnostic-private','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-performance-v57-diagnostic-'+name,'120']
    private.main(vm_dir=OUT/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker'] in ['0x57d00d57','0x57badbad'],cpu_label=name)
def summarize():
    rows=[];paths=[];signatures=[0x308,0x433,0x483,0x4e0,0x4e0]
    for profile,signature in zip(profiles(),signatures):
        path=p.R/'reports'/('win2000-performance-v57-diagnostic-'+profile['name'])/'result.json';result=p.read(path)
        assert result['benchmark_marker']=='0x57d00d57' and result['completed_records']==40 and int(result['reset_EDX_signature'],16)==signature
        actual=[r for r in result['records'] if r['variant']<4];assert len({json.dumps(r['endpoint'],sort_keys=True) for r in actual})==1
        endpoint=actual[0]['endpoint'];assert [int(endpoint[r],16) for r in ['eax','ecx','edx','esp']]==[0x0fe7a000,0,2,0x90000]
        for variant in range(5):
            samples=[r for r in result['records'] if r['variant']==variant];ticks=statistics.median(r['ticks32']/r['calls'] for r in samples)
            assert all(0<r['ticks32']<1000000 for r in samples)
            rows.append(dict(cpu=profile['name'],variant=samples[0]['name'],samples=8,calls_per_sample=samples[0]['calls'],
                median_PIT_ticks_per_call=ticks,measured_model_cycles=ticks*profile['speed']/1193182,
                resolution_cycles_per_call=2*profile['speed']/1193182/samples[0]['calls'],max_IRQs=max(r['IRQs'] for r in samples),
                endpoint=endpoint if variant<4 else samples[0]['endpoint'],raw_result=str(path),sha256=p.sha(path)))
        if profile['name']=='am386-dx40':assert any(r['ticks32']>65535 and r['IRQs']>=1 for r in actual if r['variant']==0),'Must demonstrate timer extension beyond16 bits'
        paths.append(str(path))
    a=next(r for r in rows if r['cpu']=='amd-am5x86-133' and r['variant']=='CLOCK_CONTROL');b160=next(r for r in rows if r['cpu']=='amd-am5x86-160' and r['variant']=='CLOCK_CONTROL')
    ratio=a['median_PIT_ticks_per_call']/b160['median_PIT_ticks_per_call'];assert abs(ratio/1.2-1)<0.03
    for row in rows:
        original=next(r for r in rows if r['cpu']==row['cpu'] and r['variant']=='original')
        row['cycles_saved']=original['measured_model_cycles']-row['measured_model_cycles']
    p.dump(OUT/'results.json',dict(status='PASS',results=rows,IRQ0_handler_and_capture_overhead_included=True,
        timer_wraparound_verified=True,profile160_calibration=dict(ratio=ratio,expected=1.2,within_three_percent=True),
        scope='Exact whitelisted86Box interpreter, forced execution of this386-only identification path; no Windows boot/desktop improvement or physical hardware certification.',ISO_changes=0))
    print('V57 FULL DIAGNOSTIC PIT PASS five CPUs,32-bit wraps,full endpoint equality; profile160 calibrated')
if __name__=='__main__':
    action=sys.argv[1]
    if action=='build':build()
    elif action=='summarize':summarize()
    else:run(action)
