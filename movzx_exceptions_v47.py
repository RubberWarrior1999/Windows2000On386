"""Exact Win2000 bytes in the existing protected-mode #DB/#PF test ROM."""
import inspect
import json
import sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_exception_lab_v25 as lab
OUT=v.R/'reports/movzx-v47/exceptions'


def configure():
    row=json.loads((v.R/'reports/movzx-v47/admission.json').read_text())
    old=bytes.fromhex(row['original_context']);new=bytes.fromhex(row['replacement_context'])
    aggressive=bytes.fromhex('668bca81e1000c000081f9000400009090')
    assert len(old)==len(new)==len(aggressive)==17
    lab.BENCH=OUT;lab.VARIANTS=[old,aggressive,new]
    def stores(raw):
        return ';'.join('mov %s ptr [%d],%d'%({1:'byte',2:'word',4:'dword'}[len(raw[i:i+4])],lab.BASE+i,int.from_bytes(raw[i:i+4],'little')) for i in range(0,len(raw),4))+';'
    lab.stores=stores
    source=inspect.getsource(lab.build)
    needle="mov dword ptr [{BASE}],{int.from_bytes(raw[:4],'little')};mov dword ptr [{BASE+4}],{int.from_bytes(raw[4:],'little')};mov byte ptr [{BASE+8}],0xc3;"
    assert source.count(needle)==1
    source=source.replace(needle,'{stores(raw)}mov byte ptr [{BASE+17}],0xc3;')
    source=source.replace('{BASE+8};jb more','{BASE+17};jb more')
    exec(compile(source,'win2000-v47-exception-rom','exec'),lab.__dict__)
    return lab


def run(name):
    l=configure()
    import boot_86box_private_v14 as private
    private.ROOT=v.R
    src=inspect.getsource(private.main);needle="exe=ROOT/'emulator52/86Box.exe'"
    assert src.count(needle)==1
    src=src.replace(needle,'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(src,'win2000-v47-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-movzx-v47-exceptions-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=l.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)


def analyze():
    l=configure();rows=[]
    for profile in l.b.PROFILES:
        path=v.R/'reports'/('win2000-movzx-v47-exceptions-'+profile['name'])/'result.json'
        r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==9
        cases={(c['variant'],c['mode']):c['events'] for c in r['exception_cases']}
        for mode in [1,2,3]:
            assert cases[0,mode]==cases[2,mode],(profile['name'],mode,cases[0,mode],cases[2,mode])
            if mode!=3:assert cases[0,mode]!=cases[1,mode]
            if mode==2:assert any(e[0]==14 for e in cases[0,mode])
        if profile['name']=='am386-dx40':assert cases[0,3]
        rows.append(dict(cpu=profile['name'],TF_trace_equal=True,fetch_fault_and_resume_equal=True,
                         DRx_execute_events=len(cases[0,3]),event_count=sum(len(cases[0,m]) for m in [1,2,3]),
                         result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,exact_original_and_MOVZX_bytes=True,
           context_fields=['vector','EIP','EFLAGS','CR2','error','DR6','EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI','CS','SS'],
           aggressive_deletion_rejected_by_debug_trace=True,
           scope='Actual 86Box protected-mode exceptions and transparent IRET resume, not arbitrary altered debugger contexts or a Windows boot'))
    print('EXCEPTION PASS',sum(x['event_count'] for x in rows),'contexts')


if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
