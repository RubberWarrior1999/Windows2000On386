"""Address-size memory prototype: matching DS, width, fetch/data PF and DRx."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/lea32-address-v51/memory-ROM'
def configure():
    lab.BENCH=OUT;lab.VARIANTS=[bytes.fromhex(x) for x in ['670fb700','0fbf0433','0fb70433']]
    source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4,5]:').replace('{BASE+8}','{BASE+4}').replace('{BASE+2}','{BASE}')
    needle="if mode==3:code+=f'mov eax,{BASE};mov dr0,eax;mov eax,1;mov dr7,eax;'"
    assert needle in source
    source=source.replace(needle,needle+"\n            if mode==4:code+='and dword ptr [0x51010],0xfffffffe;mov eax,cr3;mov cr3,eax;'\n            if mode==5:code+='mov eax,0x4000;mov dr0,eax;mov eax,0x70001;mov dr7,eax;'")
    source=source.replace('0xcd7|(0x100 if mode!=3 else 0)','0xcd7|(0x100 if mode in [1,2,4] else 0)')
    source=source.replace('mov ebx,0xdeadbeef','mov ebx,0x4000').replace('mov esi,0x87654321','mov esi,0')
    source=source.replace('paging:mov dword ptr [{STATE}],0x25db0001;','paging:mov word ptr [0x4000],0x9234;mov dword ptr [{STATE}],0x25db0001;')
    source=source.replace('or dword ptr [{PTE}],1;mov eax,cr3;',
        'mov eax,cr2;cmp eax,0x4000;jne restore_code;or dword ptr [0x51010],1;jmp flush_page;restore_code:or dword ptr [{PTE}],1;flush_page:mov eax,cr3;')
    exec(compile(source,'v51-address-memory-ROM','exec'),lab.__dict__);return lab
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v51-memory-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-address-memory-v51-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def analyze():
    l=configure();rows=[]
    for p in l.b.PROFILES:
        path=v.R/'reports'/('win2000-address-memory-v51-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==15
        cases={(x['variant'],x['mode']):x['events'] for x in r['exception_cases']}
        for mode in [1,2,3,4,5]:assert cases[0,mode]==cases[2,mode],(p['name'],mode)
        assert any(e[0]==14 and e[3]==0xfffd4000 for e in cases[0,4])
        if p['name']=='am386-dx40':assert cases[0,3] and any(e[5]&1 for e in cases[0,5])
        rows.append(dict(cpu=p['name'],contexts=sum(len(cases[0,m]) for m in [1,2,3,4,5]),
            execute_breakpoint_events=len(cases[0,3]),data_watchpoint_events=len(cases[0,5]),
            result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,old='670fb700',new='0fb70433',
        source_EBX='4000',source_ESI='0',DS_preserved=True,access_width=16,EA_precondition_satisfied=True,
        actual_fetch_and_data_PF_transparent_resume=True,full_contexts_equal=True,
        scope='One DS MOVZX read prototype under established inputs. No stores, LOCK/COW writes or every segment/layout form are approved.'))
    print('ADDRESS MEMORY ROM PASS',sum(x['contexts'] for x in rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
