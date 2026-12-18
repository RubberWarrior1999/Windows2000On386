"""MOV r16,[EDX] -> MOVZX: actual TF, fetch/data PF resumes and DRx reads."""
import inspect
import json
import sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/operand-prefix-v48/memory-ROM'


def configure():
    lab.BENCH=OUT
    lab.VARIANTS=[bytes.fromhex('33c9668b0a39c9'),bytes.fromhex('0fb70a39c99090'),bytes.fromhex('33c90fb70a39c9')]
    source=inspect.getsource(lab.build)
    source=source.replace('for mode in [1,2,3]:','for mode in [1,2,3,4,5]:')
    source=source.replace('mov byte ptr [{BASE+8}],0xc3','mov byte ptr [{BASE+7}],0xc3')
    source=source.replace('cmp dword ptr [esp+32],{BASE+8};jb more','cmp dword ptr [esp+32],{BASE+7};jb more')
    source=source.replace("if mode==3:code+=f'mov eax,{BASE+2};mov dr0,eax;mov eax,1;mov dr7,eax;'",
                          "if mode==3:code+=f'mov eax,{BASE+2};mov dr0,eax;mov eax,1;mov dr7,eax;'\n            if mode==4:code+='and dword ptr [0x51100],0xfffffffe;mov eax,cr3;mov cr3,eax;'\n            if mode==5:code+='mov eax,0x40000;mov dr0,eax;mov eax,0x70001;mov dr7,eax;'")
    source=source.replace('0xcd7|(0x100 if mode!=3 else 0)','0xcd7|(0x100 if mode in [1,2,4] else 0)')
    source=source.replace('mov edx,0x76543210;mov ebx','mov edx,0x40000;mov ebx')
    source=source.replace('paging:mov dword ptr [{STATE}],0x25db0001;','paging:mov word ptr [0x40000],0x9234;mov dword ptr [{STATE}],0x25db0001;')
    source=source.replace('or dword ptr [{PTE}],1;mov eax,cr3;',
                          'cmp dword ptr [edi+12],0x10000;jne restore_code;or dword ptr [0x51100],1;jmp flush_page;restore_code:or dword ptr [{PTE}],1;flush_page:mov eax,cr3;')
    exec(compile(source,'v48-memory-exception-ROM','exec'),lab.__dict__)
    return lab


def run(name):
    l=configure()
    import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main);needle="exe=ROOT/'emulator52/86Box.exe'"
    assert source.count(needle)==1
    source=source.replace(needle,'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v48-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-prefix-v48-memory-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=l.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)


def analyze():
    l=configure();rows=[]
    for profile in l.b.PROFILES:
        path=v.R/'reports'/('win2000-prefix-v48-memory-'+profile['name'])/'result.json'
        r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==15
        cases={(x['variant'],x['mode']):x['events'] for x in r['exception_cases']}
        for mode in [1,2,3,4,5]:
            assert cases[0,mode]==cases[2,mode],(profile['name'],mode,cases[0,mode],cases[2,mode])
        assert any(e[0]==14 and e[3]==0x10000 for e in cases[0,4]),'No data-page fault'
        if profile['name']=='am386-dx40':
            assert cases[0,3] and any(e[5]&1 for e in cases[0,5]),'Required 386 execution/read watchpoint did not fire'
        rows.append(dict(cpu=profile['name'],TF=True,fetch_PF_resume=True,data_PF_resume=True,
                         execute_breakpoint_events=len(cases[0,3]),data_watchpoint_events=len(cases[0,5]),
                         compared_contexts=sum(len(cases[0,m]) for m in [1,2,3,4,5]),result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,actual_16_bit_read=True,all_context_fields_equal=True,
                               no_COW_write_introduced=True,real_host_COW_test='../memory-native/results.json',
                               scope='One canonical ECX/[EDX] form. Does not approve every concrete site, SIB/segment form, or arbitrary debugger edits.'))
    print('MEMORY ROM PASS',sum(x['compared_contexts'] for x in rows),'contexts',flush=True)


if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
