"""Whole strict/maxperf helper: actual TF/DR and instruction/stack PF resumes.

Internal traces may differ. Both programs must complete with identical full
register/flag/stack state after each independent transparent fault experiment.
"""
import inspect,json,sys,struct
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/maxperf-v54/fault-ROM'
def configure():
    row=json.loads((v.R/'reports/maxperf-v54/component.json').read_text());p=v.d.pefile.PE(row['source']);q=v.d.pefile.PE(row['path'])
    start=0x40dc;end=max(x['old_rva']+len(bytes.fromhex(x['old'])) for x in row['instructions'])
    strict=bytearray(p.get_data(start,end-start));strict[0x4119-start:0x411b-start]=bytes.fromhex('0fb7')
    lab.BENCH=OUT;lab.BASE=0x30000;lab.PTE=0x510c0;lab.VARIANTS=[bytes(strict),q.get_data(start,end-start)]
    source=inspect.getsource(lab.build).replace('for mode in [1,2,3]:','for mode in [1,2,3,4,5,6]:')
    source=source.replace('buffer=0x71000+n*0x800','buffer=0x100000+n*0x4000')
    needle="mov esp,0x90000;mov dword ptr [{BASE}],{int.from_bytes(raw[:4],'little')};mov dword ptr [{BASE+4}],{int.from_bytes(raw[4:],'little')};mov byte ptr [{BASE+8}],0xc3;"
    assert needle in source
    source=source.replace(needle,'mov esp,0x90003;lea esi,[blob{variant}];mov edi,{BASE};mov ecx,{len(raw)};cld;rep movsb;mov word ptr [0x90003],0xffff;mov dword ptr [0x8fff7],0;lea eax,[returned{n}];mov [{STATE+24}],eax;mov dword ptr [{STATE+28}],{BASE+(0x91 if variant==0 else 0x8d)};')
    source=source.replace('if mode==3:code+=f\'mov eax,{BASE+2};mov dr0,eax;mov eax,1;mov dr7,eax;\'',
        'if mode==3:code+=f\'mov eax,{BASE+0x3b};mov dr0,eax;mov eax,1;mov dr7,eax;\'\n            if mode==4:code+=\'and dword ptr [0x510d0],0xfffffffe;mov eax,cr3;mov cr3,eax;\'')
    source=source.replace('popfd;call {BASE};','popfd;call {BASE};returned{n}:;')
    source=source.replace('cmp dword ptr [esp+32],{BASE+8};jb more;',
        'mov eax,[esp+32];cmp eax,[{STATE+24}];jne more;')
    needle='and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'
    # Only invalidate the page containing the next admitted instruction. Never
    # evict the caller/handler or stack page as a side effect of code faults.
    replacement='mov eax,[esp+32];cmp eax,{BASE};jb dbexit;cmp eax,{BASE+len(VARIANTS[0])};jae dbexit;shr eax,12;and dword ptr [0x51000+eax*4],0xfffffffe;mov eax,cr3;mov cr3,eax;'
    assert source.count(needle)==1;source=source.replace(needle,replacement)
    needle='more:cmp dword ptr [{STATE+12}],2;jne dbexit;'
    replacement='''more:cmp dword ptr [{STATE+12}],5;jne check_return;cmp dword ptr [esp+32],{BASE};jne dbexit;and dword ptr [0x51240],0xfffffffe;jmp flush_stack;
    check_return:cmp dword ptr [{STATE+12}],6;jne check_code;mov eax,[esp+32];cmp eax,[{STATE+28}];jne dbexit;and dword ptr [0x51240],0xfffffffe;
    flush_stack:mov eax,cr3;mov cr3,eax;jmp dbexit;
    check_code:cmp dword ptr [{STATE+12}],2;jne dbexit;'''
    assert needle in source;source=source.replace(needle,replacement)
    source=source.replace('or dword ptr [{PTE}],1;mov eax,cr3;',
        'mov eax,cr2;shr eax,12;or dword ptr [0x51000+eax*4],1;mov eax,cr3;')
    needle='cli;cld;xor eax,eax;mov dr7,eax;mov eax,[{STATE+20}]'
    source=source.replace(needle,'pushfd;pushad;mov esi,esp;mov edi,{buffer+0x3000};mov ecx,9;cld;rep movsd dword ptr es:[edi],dword ptr [esi];mov eax,dr7;mov [{buffer+0x3024}],eax;mov eax,dr6;mov [{buffer+0x3028}],eax;popad;popfd;'+needle)
    source=source.replace('mov eax,ss;mov [edi+60],eax;','mov eax,ss;mov [edi+60],eax;mov eax,dr7;mov [edi+64],eax;')
    source=source.replace('add dword ptr [{STATE+16}],64','add dword ptr [{STATE+16}],68')
    needle='    payload=bytearray(core.assemble(code,0x10000));'
    assert needle in source
    source=source.replace(needle,"    for variant,blob in enumerate(VARIANTS):code+='blob%d:'%variant+'.byte '+','.join(str(x) for x in blob)+';'\n"+needle)
    exec(compile(source,'v54-whole-helper-fault-ROM','exec'),lab.__dict__)
    summary=inspect.getsource(lab.summary).replace("'<16I'","'<17I'").replace('64*i','68*i').replace('n<=20','n<=200')
    summary=summary.replace('cases.append(dict(**c,events=events))',"cases.append(dict(**c,events=events,endpoint=list(struct.unpack_from('<11I',data,c['buffer']+0x3000))))")
    exec(compile(summary,'v54-whole-helper-event-reader','exec'),lab.__dict__);return lab
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v54-private-fault-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-maxperf-v54-fault-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-maxperf-v54-fault-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==12,(p['name'],r['benchmark_marker'])
        cases={(c['variant'],c['mode']):c for c in r['exception_cases']}
        for mode in range(1,7):
            assert cases[0,mode]['endpoint']==cases[1,mode]['endpoint'],(p['name'],mode)
            if mode in [2,4,5,6]:assert any(e[0]==14 for e in cases[1,mode]['events']),(p['name'],mode,'No required PF')
        if p['name']=='am386-dx40':assert cases[1,3]['events'],'Required execution breakpoint did not fire'
        rows.append(dict(cpu=p['name'],same_final_GPRs_flags_stack_and_DR_state=True,
            old_TF_events=len(cases[0,1]['events']),new_TF_events=len(cases[1,1]['events']),
            actual_execution_breakpoints=len(cases[1,3]['events']),
            PF_events={str(mode):sum(e[0]==14 for e in cases[1,mode]['events']) for mode in [2,4,5,6]},
            result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,full_function_strict_vs_maxperf=True,
        modes={'1':'TF over modified code','2':'Repeated code-page eviction and transparent resume','3':'Hardware execution breakpoint','4':'Out-of-line tail fetch PF','5':'Unchanged16-bit stack argument read PF','6':'Cross-page32-bit RET stack-read PF after argument consumed'},
        debug_trace_identity_required=False,accepted_debug_difference='47 versus49 owned instructions and remapped internal PCs; debugger events remain operational.',
        scope='Actual protected-mode86Box exceptions and handler IRET resumes; not Windows memory-manager, COW or OS stability certification.',
        production_promoted=False,ISO_changes=0))
    print('MAXPERF ACTUAL FAULT RESUMES PASS',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
