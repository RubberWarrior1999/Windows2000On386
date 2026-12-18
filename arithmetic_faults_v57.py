"""Real TF/#DB, fetch-PF, data-store-PF and crossing RET fault resumes."""
import inspect,re,struct,sys
import performance_v57 as p
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
from diagnostic_costs_v57 import profiles
OUT=p.O/'arithmetic-faults';BASE=0x30000
def configure(overrides=None):
    rows=p.read(p.O/'remainder-chain-proofs.json')['candidates'];programs=[];seeds=[];families=[]
    observation=p.asm('mov dword ptr [0x87000],eax')
    for row in rows:
        divisor=10 if row['name'].endswith('10') else 100;q=0x12345;r=7
        for key in ['old','new']:
            programs.append(bytes.fromhex(row[key])+observation);families.append(row['name'])
            seeds.append(f'mov eax,{q};mov ecx,0x5d9;mov edx,{r};mov ebx,{q*divisor+r};mov ebp,0x88000;mov esi,0x87654321;mov edi,0x3456789a;')
    kernel=p.read(p.O/'arithmetic-components.json')['kernels'][0]
    for key in ['old','new']:
        programs.append(bytes.fromhex(kernel[key])+observation);families.append('kernel-twice28-shared-equal-size')
        seeds.append('mov eax,0x12345678;mov ecx,0x891abcde;mov edx,0x76543210;mov ebx,0xdeadbeef;mov ebp,0x88000;mov esi,0x87654321;mov edi,0x3456789a;')
    output=OUT;modes=[1,2,3,4,5]
    if overrides:programs,seeds,families,output=overrides;modes=[1,2,3,4]
    lab.b.PROFILES=profiles();lab.BENCH=output;lab.BASE=BASE;lab.PTE=0x510c0;lab.VARIANTS=programs;lab.SEEDS=seeds
    source=inspect.getsource(lab.build).replace('for mode in [1,2,3]:','for mode in '+repr(modes)+':').replace('buffer=0x71000+n*0x800','buffer=0x100000+n*0x4000')
    needle="mov esp,0x90000;mov dword ptr [{BASE}],{int.from_bytes(raw[:4],'little')};mov dword ptr [{BASE+4}],{int.from_bytes(raw[4:],'little')};mov byte ptr [{BASE+8}],0xc3;"
    replacement='mov esp,0x90002;lea esi,[blob{variant}];mov edi,{BASE};mov ecx,{len(raw)+1};cld;rep movsb;mov dword ptr [0x87000],0;lea eax,[returned{n}];mov [{STATE+24}],eax;mov dword ptr [{STATE+28}],{BASE+len(raw)};'
    assert needle in source;source=source.replace(needle,replacement)
    source,count=re.subn(r'mov eax,0x12345678;.*?mov edi,0x3456789a;','{SEEDS[variant]}',source,flags=re.S);assert count==1
    source=source.replace('mov eax,{BASE+2};mov dr0','mov eax,{BASE};mov dr0')
    source=source.replace("if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'",
        "if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'\n            if mode==4:code+='and dword ptr [0x5121c],0xfffffffe;mov eax,cr3;mov cr3,eax;'")
    source=source.replace('popfd;call {BASE};','popfd;call {BASE};returned{n}:;')
    source=source.replace('cmp dword ptr [esp+32],{BASE+8};jb more;','mov eax,[esp+32];cmp eax,[{STATE+24}];jne more;')
    needle='and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'
    source=source.replace(needle,'mov eax,[esp+32];cmp eax,{BASE};jb dbexit;cmp eax,{BASE+max(map(len,VARIANTS))+1};jae dbexit;shr eax,12;and dword ptr [0x51000+eax*4],0xfffffffe;mov eax,cr3;mov cr3,eax;')
    source=source.replace('more:cmp dword ptr [{STATE+12}],2;jne dbexit;',
        'more:cmp dword ptr [{STATE+12}],5;jne check_code;mov eax,[esp+32];cmp eax,[{STATE+28}];jne dbexit;and dword ptr [0x51240],0xfffffffe;mov eax,cr3;mov cr3,eax;jmp dbexit;check_code:cmp dword ptr [{STATE+12}],2;jne dbexit;')
    source=source.replace('or dword ptr [{PTE}],1;mov eax,cr3;','mov eax,cr2;shr eax,12;or dword ptr [0x51000+eax*4],1;mov eax,cr3;')
    if overrides:
        needle='cmp dword ptr [{STATE+12}],3;je dbexit;'
        source=source.replace(needle,'cmp dword ptr [{STATE+20}],32;jb below_cap;and dword ptr [esp+40],0xfffffeff;jmp dbexit;below_cap:'+needle)
    needle='cli;cld;xor eax,eax;mov dr7,eax;mov eax,[{STATE+20}]'
    capture='pushfd;pushad;mov esi,esp;mov edi,{buffer+0x3000};mov ecx,9;cld;rep movsd dword ptr es:[edi],dword ptr [esi];mov eax,dr7;mov [{buffer+0x3024}],eax;mov eax,dr6;mov [{buffer+0x3028}],eax;mov eax,[0x87000];mov [{buffer+0x302c}],eax;popad;popfd;'
    assert needle in source;source=source.replace(needle,capture+needle)
    needle='    payload=bytearray(core.assemble(code,0x10000));'
    source=source.replace(needle,"    for variant,blob in enumerate(VARIANTS):code+='blob%d:'%variant+'.byte '+','.join(str(x) for x in blob+b'\\xc3')+';'\n"+needle)
    exec(compile(source,'v57-arithmetic-fault-ROM','exec'),lab.__dict__)
    text=inspect.getsource(lab.summary).replace('n<=20','n<=200')
    text=text.replace('cases.append(dict(**c,events=events))',"cases.append(dict(**c,events=events,endpoint=list(struct.unpack_from('<12I',data,c['buffer']+0x3000))))")
    exec(compile(text,'v57-arithmetic-fault-reader','exec'),lab.__dict__)
    return families
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=p.R;text=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(text,'v57-private-arithmetic-faults','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-performance-v57-faults-'+name,'90'];private.main(vm_dir=OUT/name,summary_fn=lab.summary,
        stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def summarize():
    families=configure();rows=[]
    for profile in profiles():
        path=p.R/'reports'/('win2000-performance-v57-faults-'+profile['name'])/'result.json';result=p.read(path)
        assert result['benchmark_marker']=='0x24b0d00d' and result['completed_cases']==30
        cases={(r['variant'],r['mode']):r for r in result['exception_cases']};groups=[]
        for family in range(3):
            old,new=family*2,family*2+1
            for mode in [1,2,3,4,5]:
                a,b=cases[old,mode],cases[new,mode];assert a['endpoint']==b['endpoint'],(profile['name'],family,mode,a['endpoint'],b['endpoint'])
                assert a['endpoint'][7]==a['endpoint'][11]
                if mode in [2,4,5]:assert any(e[0]==14 for e in a['events']) and any(e[0]==14 for e in b['events'])
                if mode==1:assert any(e[0]==1 for e in a['events']) and any(e[0]==1 for e in b['events'])
            data_old=[e for e in cases[old,4]['events'] if e[0]==14];data_new=[e for e in cases[new,4]['events'] if e[0]==14]
            # Same data address, #PF error, CF/defined flags and all live inputs.
            assert [(e[3],e[4]) for e in data_old]==[(e[3],e[4]) for e in data_new]
            groups.append(dict(family=families[old],modes_passed=[1,2,3,4,5],full_resumed_endpoint_equal=True,
                execution_breakpoints_old=len(cases[old,3]['events']),execution_breakpoints_new=len(cases[new,3]['events']),
                data_PF_old=data_old,data_PF_new=data_new,
                accepted_dead_EAX_at_spill=family==2,live_data_address_and_error_equal=True))
        rows.append(dict(cpu=profile['name'],groups=groups,raw_result=str(path),sha256=p.sha(path)))
    p.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,total_cases=150,mode_names={1:'TF',2:'Repeated instruction fetch PF',3:'Execution breakpoint',4:'Data store PF',5:'Cross-page RET32 PF'},
        debugger_event_identity_required=False,RF_and_DR_contexts_observed=True,execution_breakpoint_486_limit='Some486 models do not deliver the configured execute breakpoint; no physical486 hardware certification is claimed.',
        scope='Actual private protected-mode86Box faults and IRET recovery; not a Windows memory-manager/COW or prolonged stability test.',ISO_changes=0))
    print('V57 ACTUAL FAULT RESUMES PASS150 cases,5 CPUs,3 families; same full endpoint and live data-fault inputs')
if __name__=='__main__':
    action=sys.argv[1]
    if action=='build':configure();lab.build()
    elif action=='summarize':summarize()
    else:run(action)
