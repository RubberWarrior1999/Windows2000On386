"""Real emulator #PF/#DB and IRET resumes for XCHG proposals, not Windows MM."""
import inspect,json,sys
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import NT4
import arithmetic_faults_v57 as original
ROOT=OUT/'atomic-faults'
FORMS=[('CLI-MOV-reference','9cfa8b0189119d39c0'),('four','89d08701'),('five','92870139c0'),('six','89d0870139c0')]

def configure():
    tail=bytes.fromhex('89f239c0a300700800') # common EDX kill, flags kill, endpoint observation
    programs=[bytes.fromhex(raw)+tail for _,raw in FORMS]
    seeds=['mov eax,0x12345678;mov ecx,0x87000;mov edx,20;mov ebx,0xdeadbeef;mov ebp,0x88000;mov esi,0x87654321;mov edi,0x3456789a;']*len(programs)
    original.configure((programs,seeds,[n for n,_ in FORMS],ROOT));return original.lab

def run(name):
    lab=configure();import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    assert sha(NT4/'emulator52/86Box.exe')=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    exec(compile(source,'v59-XCHG-real-faults','exec'),private.__dict__);sys.argv=[sys.argv[0],'perf-v59-XCHG-faults-'+name,'90'];private.main(vm_dir=ROOT/name,summary_fn=lab.summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)

def collect():
    profiles=original.profiles();rows=[]
    for profile in profiles:
        path=R/'reports'/('perf-v59-XCHG-faults-'+profile['name'])/'result.json';r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==16,(profile['name'],r.get('benchmark_marker'))
        cases={(x['variant'],x['mode']):x for x in r['exception_cases']};contexts=[]
        for mode in [1,2,3,4]:
            baseline=cases[0,mode]['endpoint']
            for i in range(1,4):assert cases[i,mode]['endpoint']==baseline,(profile['name'],i,mode,'Resumed endpoint difference')
        for i,(name,raw) in enumerate(FORMS):
            events=[e for e in cases[i,4]['events'] if e[0]==14];assert events,(profile['name'],name,'Missing real data fault')
            # Relative CR2 0x57000 maps to the operand 0x87000 (BASE=0x30000).
            operand=[e for e in events if e[3]==0x57000];assert operand
            contexts.append(dict(form=name,bytes=raw,operand_PF=operand,EAX=operand[0][6],EDX=operand[0][8],CR2=operand[0][3]+0x30000,error=operand[0][4]))
        assert contexts[0]['EAX']==0x12345678 and contexts[1]['EAX']==20 and contexts[2]['EDX']==0x12345678 and contexts[3]['EAX']==20
        rows.append(dict(cpu=profile['name'],result_SHA256=sha(path),completed_cases=16,resumed_endpoints_equal_under_common_kills=True,fault_contexts=contexts,strict_intermediate_contexts_equal=False))
    report=dict(status='REAL_FAULT_COUNTEREXAMPLES_AND_RESUME_PASS',profiles=rows,total_cases=80,common_tail='MOV EDX,ESI; CMP EAX,EAX; observation store',windows_MM_COW_certified=False,NMI_DMA_certified=False,production_promoted=False,scope='Private diskless 86Box models. Actual protected-mode #PF/#DB and IRET, not physical hardware or Windows exception recovery. 486 execution breakpoint delivery limitations remain explicit in raw logs.')
    (ROOT/'results.json').write_text(json.dumps(report,indent=2));print('REAL XCHG FAULTS',len(rows),'profiles; different fault EAX/EDX preserved as regressions',flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':assert not ROOT.exists();configure().build()
    elif sys.argv[1]=='summarize':collect()
    else:run(sys.argv[1])
