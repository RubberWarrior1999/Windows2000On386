"""Sequence-level TF/RF/DR6/DR7/fetch-PF with full endpoint snapshots."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/lea-sequences-v53/exceptions'
def configure():
    lab.BENCH=OUT;lab.BASE=0x30ffc;lab.PTE=0x510c4
    lab.VARIANTS=[bytes.fromhex(x) for x in ['33d28d0413','33d289d890','33d28d4300']]
    source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4,6]:')
    source=source.replace('for variant,raw in enumerate(VARIANTS):\n        for mode in [1,2,3,4,6]:',
        'for variant,mode in [(v,m) for v in range(len(VARIANTS)) for m in [1,2,3,4]]+[(v,6) for v in range(len(VARIANTS))]:\n        raw=VARIANTS[variant]\n        if True:')
    source=source.replace('{BASE+8}','{BASE+5}')
    needle="if mode==3:code+=f'mov eax,{BASE+2};mov dr0,eax;mov eax,1;mov dr7,eax;'"
    assert needle in source
    source=source.replace(needle,needle+"\n            if mode==4:code+=f'and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'\n            if mode==6:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'\n            entry=(f'call rf{n};resume{n}:jmp endrf{n};rf{n}:push {0xcd7|0x10000};push 8;push {BASE};iretd;endrf{n}:' if mode==6 else f'push {0xcd7|(0x100 if mode!=3 else 0)};popfd;call {BASE};')")
    source=source.replace('            push {0xcd7|(0x100 if mode!=3 else 0)};popfd;call {BASE};','            mov dword ptr [0x8fff4],0;{entry};')
    # Capture old/new final architectural state before harness CLI/CLD changes.
    needle='cli;cld;xor eax,eax;mov dr7,eax;mov eax,[{STATE+20}]'
    replacement='pushfd;pushad;mov esi,esp;mov edi,{buffer+0x600};mov ecx,9;cld;rep movsd dword ptr es:[edi],dword ptr [esi];mov eax,dr7;mov [{buffer+0x624}],eax;mov eax,dr6;mov [{buffer+0x628}],eax;popad;popfd;'+needle
    assert needle in source;source=source.replace(needle,replacement)
    needle='mov eax,ss;mov [edi+60],eax;'
    assert source.count(needle)==2
    source=source.replace(needle,needle+'mov eax,dr7;mov [edi+64],eax;')
    source=source.replace('add dword ptr [{STATE+16}],64','add dword ptr [{STATE+16}],68')
    exec(compile(source,'v53-sequence-exception-ROM','exec'),lab.__dict__)
    summary=inspect.getsource(lab.summary).replace("'<16I'","'<17I'").replace("64*i","68*i")
    needle='cases.append(dict(**c,events=events))'
    assert needle in summary
    summary=summary.replace(needle,"cases.append(dict(**c,events=events,endpoint=list(struct.unpack_from('<11I',data,c['buffer']+0x600))))")
    exec(compile(summary,'v53-sequence-event-reader','exec'),lab.__dict__);return lab
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v53-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea-sequence-v53-exceptions-r3-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-lea-sequence-v53-exceptions-r3-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==15
        cases={(x['variant'],x['mode']):x for x in r['exception_cases']};diff=[]
        for mode in [1,2,3,4,6]:
            old,new=cases[0,mode],cases[2,mode]
            if old['events']!=new['events'] or old['endpoint']!=new['endpoint']:diff.append(dict(mode=mode,old=old,new=new))
            if mode in [1,2,4]:assert cases[0,mode]['events']!=cases[1,mode]['events'],'Lost-boundary negative did not differ'
            if mode in [2,4]:assert any(e[0]==14 for e in old['events'])
        if p['name']=='am386-dx40':
            assert cases[0,3]['events'],'Control execute breakpoint did not fire'
            assert not cases[0,6]['events'],'RF did not suppress the execution breakpoint'
            assert cases[0,6]['endpoint'][9]&1,'RF test did not retain enabled DR7'
        rows.append(dict(cpu=p['name'],equal=not diff,differences=diff,
            compared_contexts=sum(len(cases[0,m]['events']) for m in [1,2,3,4,6]),RF_suppression_events=len(cases[0,6]['events']),
            control_execution_breakpoint_events=len(cases[0,3]['events']),result=str(path),sha256=v.sha_file(path)))
    passed=all(r['equal'] for r in rows)
    v.dump(OUT/'tests.json',dict(status='PASS' if passed else 'REJECT_CONTEXT_MISMATCH',CPUs=rows,
        old='33d28d0413',new='33d28d4300',negative='33d289d890',instruction_sizes=[2,3],
        events=['vector','EIP-relative','EFLAGS including RF/TF','CR2-relative','error','DR6','8 GPRs','CS','SS','DR7'],
        endpoints=['EDI','ESI','EBP','saved ESP','EDX','ECX','EBX','EAX','EFLAGS','DR7','DR6'],
        RF_test='IRETD enters first instruction with RF set and its hardware execution breakpoint enabled; Am386 control must fire without RF.',
        scope='Exact register-only prototype; transparent fetch resumes and actual debugger machinery in 86Box. No blanket hardware or real-site certification.',
        no_production_NOP=True))
    print('SEQUENCE EXCEPTIONS','PASS' if passed else 'CONTEXT MISMATCH',flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
