"""Real exception contexts for LEA32 with correlated nonzero high halves."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/lea32-address-v51/exceptions'
ALIGNED='--aligned' in sys.argv
if ALIGNED:
    sys.argv.remove('--aligned');OUT=v.R/'reports/lea32-address-v51/exceptions-aligned'
def configure():
    lab.BENCH=OUT;lab.BASE=0x30000 if ALIGNED else 0x30ffe;lab.PTE=0x510c0 if ALIGNED else 0x510c4
    lab.VARIANTS=[bytes.fromhex(x) for x in ['678d00','8d4300','8d0433']]
    source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4]:').replace('{BASE+8}','{BASE+3}').replace('{BASE+2}','{BASE}')
    source=source.replace('mov ebx,0xdeadbeef','mov ebx,0x10000').replace('mov esi,0x87654321','mov esi,0xffff0001')
    needle="if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'"
    assert needle in source
    source=source.replace(needle,needle+"\n            if mode==4:code+=f'and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;'")
    exec(compile(source,'v51-LEA32-exceptions','exec'),lab.__dict__);return lab
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v51-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea32-v51-exceptions-'+('aligned-' if ALIGNED else '')+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-lea32-v51-exceptions-'+('aligned-' if ALIGNED else '')+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==12
        cases={(x['variant'],x['mode']):x['events'] for x in r['exception_cases']}
        differences=[]
        for mode in [1,2,3,4]:
            if cases[0,mode]!=cases[2,mode]:differences.append(dict(mode=mode,old=cases[0,mode],new=cases[2,mode]))
            if mode!=3:assert cases[0,mode]!=cases[1,mode]
            if mode in [2,4]:assert any(e[0]==14 for e in cases[0,mode])
        if p['name']=='am386-dx40':assert cases[0,3]
        rows.append(dict(cpu=p['name'],contexts=sum(len(cases[0,m]) for m in [1,2,3,4]),equal=not differences,differences=differences,
            execute_breakpoint_events=len(cases[0,3]),result=str(path),sha256=v.sha_file(path)))
    passed=all(r['equal'] for r in rows)
    v.dump(OUT/'tests.json',dict(status='PASS' if passed else 'REJECT_CONTEXT_MISMATCH',CPUs=rows,old='678d00',new='8d0433',
        source_EBX='00010000',source_ESI='ffff0001',sum_mod32=1,high_bits_correlated_not_zero=True,
        TF_and_fetch_PF_transparent_resume_tested=True,instruction_crosses_page=not ALIGNED,full_contexts_equal=passed,
        scope='86Box 5.2 protected mode under the explicit correlation; no data access. Mismatches reject this fixture and are not silently classified as hardware behavior. No real-site approval.'))
    print('LEA32 EXCEPTIONS', 'PASS' if passed else 'CONTEXT MISMATCH',sum(x['contexts'] for x in rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
