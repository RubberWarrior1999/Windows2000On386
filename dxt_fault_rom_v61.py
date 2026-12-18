"""DXT original/142-byte candidate: actual CPL3 #PF, COW copy and IRET ROM.

The miniature pager is an experiment, NOT the Windows memory manager.
"""
import argparse,inspect,json,struct,sys
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
from dxt_shared_v61 import candidate
from diagnostic_costs_v57 import profiles,b
from validate_movzx_boundary_v46 import NT4
import direct_386_backend as d
DIRECTORY=OUT/'DXTMSFT/user-fault-ROM'
STATE=0x70000;LOG=0x200000;TARGET=0x87000;COW=0x89000;BASE=0x100000
MODES=['recognized','fallback','signature_read_np','iat_read_np','target_np','target_COW','stack_COW','user_fetch_np','target_supervisor_denied','fallback_target_COW']

def build():
    inv,h,im,iat,identity,old,new=candidate();b.BENCH=DIRECTORY;b.CASES=[];b.PROFILES=profiles();b.PROGRAM_TRANSFORM=None;b.build()
    ptr=identity['pointer'];provider_page=ptr&~4095;provider_pte=0x55000+((ptr>>12)&1023)*4
    blobs=[(BASE+h['start'],old),(0x30000,d.asm(f'push {TARGET};call {BASE+h["start"]};int 0x80',0x30000)),(ptr,bytes.fromhex(identity['implementation_bytes'])),(0x35000,d.asm('mov ecx,[esp+4];add dword ptr [ecx],7;mov edx,0xa5a5a5a5;mov eax,0x31415926;ret 4',0x35000))]
    code=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;cli;cld;mov esp,0x90000;
    mov [{STATE+8}],edx;mov dword ptr [{STATE}],0x61f00001;mov dword ptr [{STATE+4}],0;
    mov al,255;out 0x21,al;out 0xa1,al;
    mov edi,0x62000;xor eax,eax;mov ecx,26;rep stosd;mov dword ptr [0x62004],0x90000;mov dword ptr [0x62008],16;mov word ptr [0x62066],104;
    mov ax,40;ltr ax;
    mov eax,fatal;call vector;mov edi,0x60000;mov ecx,256;init_idt:mov [edi],eax;mov [edi+4],edx;add edi,8;loop init_idt;
    mov eax,pagefault;call vector;mov [0x60070],eax;mov [0x60074],edx;
    mov eax,returned;call vector;or edx,0x6000;mov [0x60400],eax;mov [0x60404],edx;lidt [idtr];
    xor eax,eax;mov edi,0x50000;mov ecx,0x1800;rep stosd;
    mov dword ptr [0x50000],0x51007;mov edi,0x51000;mov eax,7;mov ecx,1024;init_pt:stosd;add eax,4096;loop init_pt;
    mov dword ptr [{0x50000+(ptr>>22)*4}],0x55007;mov dword ptr [{provider_pte}],0x56007;
    mov eax,0x50000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;
    '''
    for n,(at,blob) in enumerate(blobs):code+=f'lea esi,[blob{n}];mov edi,{at};mov ecx,{len(blob)};rep movsb;'
    cases=[]
    for variant,body in enumerate([old,new]):
        for mode in MODES:
            n=len(cases);buffer=LOG+n*0x1000
            code+=f'''case{n}:cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov esp,0x90000;
            mov dword ptr [{STATE+12}],{buffer};mov dword ptr [{STATE+16}],0;mov dword ptr [{STATE+20}],{MODES.index(mode)};
            lea eax,[case{n+1}];mov [{STATE+24}],eax;
            mov edi,0x51000;mov eax,7;mov ecx,1024;reset_pt{n}:stosd;add eax,4096;loop reset_pt{n};
            mov dword ptr [{provider_pte}],0x56007;mov dword ptr [0x51218],0x87003;mov eax,cr3;mov cr3,eax;
            lea esi,[body{variant}];mov edi,{BASE+h['start']};mov ecx,{len(body)};rep movsb;
            mov dword ptr [{BASE+iat}],{0x35000 if mode in ['fallback','fallback_target_COW'] else ptr};
            mov dword ptr [{TARGET}],0x10203040;mov dword ptr [{COW}],0xcccccccc;
            mov dword ptr [0x8a000],0xdddddddd;
            '''
            if mode=='signature_read_np':code+=f'and dword ptr [{provider_pte}],0xfffffffe;'
            if mode=='iat_read_np':code+=f'and dword ptr [{0x51000+((BASE+iat)>>12)*4}],0xfffffffe;'
            if mode=='target_np':code+='and dword ptr [0x5121c],0xfffffffe;'
            if mode in ['target_COW','fallback_target_COW']:code+='and dword ptr [0x5121c],0xfffffffd;'
            if mode=='stack_COW':code+='and dword ptr [0x51220],0xfffffffd;'
            if mode=='user_fetch_np':code+='and dword ptr [0x510c0],0xfffffffe;'
            if mode=='target_supervisor_denied':code+='and dword ptr [0x5121c],0xfffffffb;'
            code+=f'''mov eax,cr3;mov cr3,eax;mov ax,0x23;mov ds,ax;mov es,ax;mov fs,ax;mov gs,ax;
            push 0x23;push 0x88ff0;push 0xad7;push 0x1b;push 0x30000;
            mov eax,0x12345678;mov ecx,0x891abcde;mov edx,0x76543210;mov ebx,0xdeadbeef;mov ebp,0x23456789;mov esi,0x87654321;mov edi,0x3456789a;iretd;'''
            cases.append(dict(index=n,variant=variant,mode=mode,buffer=buffer))
    code+=f'''case{len(cases)}:mov dword ptr [{STATE}],0x61f0d00d;stop:cli;hlt;jmp stop;
    vector:mov edx,eax;and eax,65535;or eax,0x80000;and edx,0xffff0000;or edx,0x8e00;ret;
    returned:pushad;cld;mov edi,[{STATE+12}];add edi,0x800;mov esi,esp;mov ecx,13;rep movsd;
    mov edi,[{STATE+12}];mov eax,[{TARGET}];mov [edi+0x840],eax;mov eax,[{COW}];mov [edi+0x844],eax;
    mov eax,[0x5121c];mov [edi+0x848],eax;mov eax,[{STATE+16}];mov [edi+0x84c],eax;mov eax,[0x86000];mov [edi+0x854],eax;
    mov dword ptr [edi+0x850],1;inc dword ptr [{STATE+4}];jmp dword ptr [{STATE+24}];
    pagefault:pushad;cld;mov edi,[{STATE+12}];mov eax,[{STATE+16}];shl eax,7;add edi,eax;
    mov esi,esp;mov ecx,14;rep movsd;mov eax,cr2;mov [edi],eax;
    inc dword ptr [{STATE+16}];cmp dword ptr [{STATE+16}],8;ja fatal;
    cmp dword ptr [{STATE+20}],8;je deny;
    cmp dword ptr [{STATE+20}],5;je cow_target;cmp dword ptr [{STATE+20}],9;je cow_target;
    cmp dword ptr [{STATE+20}],6;je cow_stack;
    mov eax,cr2;cmp eax,{provider_page};jb lowpage;cmp eax,{provider_page+4096};jae lowpage;
    or dword ptr [{provider_pte}],1;jmp repaired;
    lowpage:shr eax,12;or dword ptr [0x51000+eax*4],1;jmp repaired;
    cow_target:mov esi,{TARGET};mov edi,{COW};mov ecx,1024;rep movsd;mov dword ptr [0x5121c],{COW|7};jmp repaired;
    cow_stack:mov esi,0x88000;mov edi,0x8a000;mov ecx,1024;rep movsd;mov dword ptr [0x51220],0x8a007;
    repaired:mov eax,cr3;mov cr3,eax;popad;add esp,4;iretd;
    deny:mov edi,[{STATE+12}];mov dword ptr [edi+0x850],2;inc dword ptr [{STATE+4}];jmp dword ptr [{STATE+24}];
    fatal:mov dword ptr [{STATE}],0x61f0bad0;mov eax,cr2;mov [{STATE+28}],eax;cli;hlt;jmp fatal;
    idtr:.word 2047;.long 0x60000;'''
    for n,(_,blob) in enumerate(blobs):code+=f'blob{n}:.byte '+','.join(map(str,blob))+';'
    for n,blob in enumerate([old,new]):code+=f'body{n}:.byte '+','.join(map(str,blob))+';'
    code=code.replace('rep movsd;','rep movsd dword ptr es:[edi],dword ptr [esi];')
    (DIRECTORY/'program.asm').write_text(code)
    payload=b.core.assemble(code,0x10000);assert len(payload)<0xe000
    # Extend boot GDT with ring3 code/data and a 32-bit TSS at physical 0x62000.
    gdt=struct.pack('<6Q',0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00cffa000000ffff,0x00cff2000000ffff,0x0000890620000067)
    for profile in b.PROFILES:
        path=next((DIRECTORY/profile['name']/'roms/machines'/profile['machine']).glob('*.bin'));rom=bytearray(path.read_bytes()[:65536]);rom[0x800:0x806]=struct.pack('<HI',47,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xf000:0xf000+len(gdt)]=gdt
        # Existing real-mode copier length must include the additional GDT slots.
        needle=b'\xb9\x18\xe0';assert rom[:256].count(needle)==1;start=rom.index(needle,0,256);rom[start:start+3]=b'\xb9\x30\xe0'
        path.write_bytes(bytes(rom) if profile['machine']=='asus386' else bytes(rom)*2)
    put('DXTMSFT/user-fault-ROM/experiment.json',dict(cases=cases,assembly=code,payload_bytes=len(payload),source_image_sha256=h['image_sha256'],helper_RVA=h['start'],original_sha256=sha(old),candidate_sha256=sha(new),profiles=b.PROFILES,scope='Actual CPL3 faults with synthetic transparent pager; no Windows COW certificate'))
    print('DXT CPL3 fault ROM built',len(payload),len(cases),'cases per CPU',flush=True)

def summary(data):
    marker,count,signature=struct.unpack_from('<III',data,STATE);rows=[]
    if marker==0x61f0d00d:
        for case in read(DIRECTORY/'experiment.json')['cases']:
            at=case['buffer'];n=struct.unpack_from('<I',data,at+0x84c)[0]
            if case['mode']=='target_supervisor_denied':n=1
            assert n<=8
            rows.append(dict(case,events=[list(struct.unpack_from('<15I',data,at+128*i)) for i in range(n)],endpoint=list(struct.unpack_from('<13I',data,at+0x800)),target=struct.unpack_from('<I',data,at+0x840)[0],cow=struct.unpack_from('<I',data,at+0x844)[0],pte=struct.unpack_from('<I',data,at+0x848)[0],status=struct.unpack_from('<I',data,at+0x850)[0],original_backing=struct.unpack_from('<I',data,at+0x854)[0]))
    return dict(bugcheck=['0x0'],processes=[],benchmark_marker=hex(marker),completed_cases=count,reset_EDX_signature=hex(signature),cases=rows,fatal_CR2=hex(struct.unpack_from('<I',data,STATE+28)[0]),original_target_backing=hex(struct.unpack_from('<I',data,TARGET)[0]))

def run(cpu,tag):
    import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    source=source.replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,','            if not candidates:continue\n            assert len(candidates)==1,')
    exec(compile(source,'DXT-CPL3-private-run','exec'),private.__dict__);sys.argv=[sys.argv[0],'win2000-v61-dxt-user-'+cpu+'-'+tag,'90'];private.main(vm_dir=DIRECTORY/cpu,summary_fn=summary,stop_when=lambda r:r['benchmark_marker'] in ['0x61f0d00d','0x61f0bad0'],cpu_label=cpu)

def analyze(tag):
    rows=[]
    for cpu in [p['name'] for p in profiles()]:
        path=R/'reports'/('win2000-v61-dxt-user-'+cpu+'-'+tag)/'result.json';r=read(path);assert r['benchmark_marker']=='0x61f0d00d' and r['completed_cases']==20,(cpu,r['benchmark_marker'])
        by={(x['variant'],x['mode']):x for x in r['cases']};checks=[]
        for mode in MODES:
            a,b=by[0,mode],by[1,mode];denied=mode=='target_supervisor_denied';ok=a['status']==b['status']==(2 if denied else 1)
            if not denied:ok &= a['endpoint']==b['endpoint'] and a['target']==b['target'] and a['endpoint'][9]==0x1b and a['endpoint'][12]==0x23
            if mode not in ['recognized','fallback']:ok &= bool(a['events']) and bool(b['events'])
            for v in [a,b]:
                for event in v['events']:ok &= event[10]==0x1b and event[13]==0x23 and bool(event[8]&4)
            if mode in ['target_COW','fallback_target_COW']:ok &= a['target']==a['cow']==b['target']==b['cow'] and a['pte']&~4095==COW and all(e[8]&7==7 for v in [a,b] for e in v['events']) and a['original_backing']==b['original_backing']==0x10203040
            checks.append(dict(mode=mode,passed=bool(ok),old_faults=len(a['events']),new_faults=len(b['events']),fault_contexts_equal=a['events']==b['events'],transparent_resume=not denied))
        rows.append(dict(CPU=cpu,checks=checks,passed=all(c['passed'] for c in checks),source=str(path),sha256=sha(path.read_bytes())))
    put('DXTMSFT/user-fault-results.json',dict(rows=rows,passed=all(r['passed'] for r in rows),scope='86Box protected-mode CPL3 #PF, synthetic COW and IRET; not Windows MM, asynchronous exceptions, hardware concurrency or integration certification',integration_certificates=0))
    print('DXT actual user #PF results',[(r['CPU'],r['passed']) for r in rows],flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu');ap.add_argument('--tag',default='r1');a=ap.parse_args()
    if a.action=='build':build()
    elif a.action=='run':run(a.cpu,a.tag)
    else:analyze(a.tag)
