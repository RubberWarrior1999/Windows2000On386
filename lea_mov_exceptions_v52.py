"""Actual LEA/MOV debug and fetch fault contexts, unchanged individual size."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
REG='--register' in sys.argv
if REG:sys.argv.remove('--register')
TAG='register-r2' if REG else 'absolute'
OUT=v.R/'reports/lea-mov-v52'/('exceptions-'+TAG)
def configure():
    lab.BENCH=OUT;lab.BASE=0x30fff if REG else 0x30ffb;lab.PTE=0x510c4
    lab.VARIANTS=[bytes.fromhex(x) for x in (['8d06','89c0','89f0'] if REG else ['8d0578563412','b87856341290','c7c078563412'])]
    size=len(lab.VARIANTS[0]);source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4]:').replace('{BASE+2}','{BASE}').replace('{BASE+8}','{BASE+'+str(size)+'}')
    needle="if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'"
    assert needle in source
    source=source.replace(needle,needle+"\n            if mode==4:code+=f'and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'")
    exec(compile(source,'v52-LEA-MOV-exceptions','exec'),lab.__dict__);return lab
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v52-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea-mov-v52-exceptions-'+TAG+'-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-lea-mov-v52-exceptions-'+TAG+'-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==12
        cases={(x['variant'],x['mode']):x['events'] for x in r['exception_cases']};diff=[]
        for mode in [1,2,3,4]:
            if cases[0,mode]!=cases[2,mode]:diff.append(dict(mode=mode,old=cases[0,mode],new=cases[2,mode]))
            if mode!=3:assert cases[0,mode]!=cases[1,mode]
            if mode in [2,4]:assert any(e[0]==14 for e in cases[0,mode])
        if p['name']=='am386-dx40':assert cases[0,3]
        rows.append(dict(cpu=p['name'],contexts=sum(len(cases[0,m]) for m in [1,2,3,4]),equal=not diff,differences=diff,
            execute_breakpoint_events=len(cases[0,3]),result=str(path),sha256=v.sha_file(path)))
    passed=all(r['equal'] for r in rows)
    v.dump(OUT/'tests.json',dict(status='PASS' if passed else 'REJECT_CONTEXT_MISMATCH',CPUs=rows,
        old=lab.VARIANTS[0].hex(),new=lab.VARIANTS[2].hex(),full_contexts_equal=passed,
        TF_and_cross_page_fetch_PF_transparent_resume_tested=True,
        scope='Canonical single-instruction same-size LEA/MOV prototype; no data access. Not concrete real-site approval.'))
    print('LEA MOV EXCEPTIONS',TAG,'PASS' if passed else 'CONTEXT MISMATCH',flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
