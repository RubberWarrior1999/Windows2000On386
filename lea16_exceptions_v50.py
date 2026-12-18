"""LEA low-word equivalence with real TF/DR0/fetch fault and high inputs."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/lea16-address-v50/exceptions'

def configure():
    lab.BENCH=OUT;lab.BASE=0x30ffd;lab.PTE=0x510c4
    lab.VARIANTS=[bytes.fromhex(x) for x in ['66678d00','8d043390','668d0433']]
    source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4]:')
    source=source.replace('{BASE+8}','{BASE+4}').replace('{BASE+2}','{BASE}')
    needle="if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'"
    assert needle in source
    source=source.replace(needle,needle+"\n            if mode==4:code+=f'and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'")
    exec(compile(source,'v50-LEA-exceptions','exec'),lab.__dict__)
    return lab

def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v50-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea16-v50-exceptions-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)

def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-lea16-v50-exceptions-'+p['name'])/'result.json'
        r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==12
        cases={(x['variant'],x['mode']):x['events'] for x in r['exception_cases']}
        for mode in [1,2,3,4]:
            assert cases[0,mode]==cases[2,mode],(p['name'],mode)
            if mode!=3:assert cases[0,mode]!=cases[1,mode]
            if mode in [2,4]:assert any(e[0]==14 for e in cases[0,mode])
        if p['name']=='am386-dx40':assert cases[0,3]
        rows.append(dict(cpu=p['name'],contexts=sum(len(cases[0,m]) for m in [1,2,3,4]),
            execute_breakpoint_events=len(cases[0,3]),result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,old='66678d00',new='668d0433',
        source_EBX='deadbeef',source_ESI='87654321',initial_EAX='12345678',
        TF_and_fetch_PF_transparent_resume=True,cross_page_instruction=True,full_contexts_equal=True,
        event_layout=['vector','EIP-relative','EFLAGS','CR2-relative','error','DR6','8 GPRs','CS','SS'],
        scope='Canonical single-instruction form only; no data memory access. No claim for arbitrary debugger edits or all site layouts.'))
    print('LEA EXCEPTIONS PASS',sum(x['contexts'] for x in rows),flush=True)

if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
