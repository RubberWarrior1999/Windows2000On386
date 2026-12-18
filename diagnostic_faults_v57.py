"""Bounded debugger/fetch-PF sampling followed by full diagnostic completion."""
import inspect,sys
import performance_v57 as p
import arithmetic_faults_v57 as a
OUT=p.O/'diagnostic-faults'
def configure():
    variants=p.read(p.O/'diagnostic-variants.json')['variants'];programs=[];seeds=[];families=[]
    for candidate in variants[1:]:
        for row in [variants[0],candidate]:
            body=bytes.fromhex(row['raw'])
            # Assemble the forward local branch with a fixed-size literal body.
            text='call test;mov dword ptr [0x87000],eax;jmp done;test:.byte '+','.join(str(x) for x in body)+';done:'
            programs.append(p.asm(text));families.append(candidate['name'])
            seeds.append('mov eax,0x12345678;mov ecx,0xffff4321;mov edx,0x76543210;mov ebx,0xdeadbeef;mov ebp,0x88000;mov esi,0x87654321;mov edi,0x3456789a;')
    return a.configure((programs,seeds,families,OUT))
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=p.R;text=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(a.NT4/'emulator52/86Box.exe'))+')')
    exec(compile(text,'v57-diagnostic-debug-resume','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-performance-v57-diagnostic-faults-'+name,'120'];private.main(vm_dir=OUT/name,summary_fn=a.lab.summary,
        stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)
def summarize():
    names=configure();rows=[]
    for profile in a.profiles():
        path=p.R/'reports'/('win2000-performance-v57-diagnostic-faults-'+profile['name'])/'result.json';result=p.read(path)
        assert result['benchmark_marker']=='0x24b0d00d' and result['completed_cases']==24
        cases={(r['variant'],r['mode']):r for r in result['exception_cases']};groups=[]
        for n in range(3):
            for mode in [1,2,3,4]:
                old,new=cases[2*n,mode],cases[2*n+1,mode];assert old['endpoint']==new['endpoint'],(profile['name'],names[2*n],mode,old['endpoint'],new['endpoint'])
                assert old['endpoint'][7]==old['endpoint'][11]==0x0fe7a000
                if mode in [2,4]:assert any(e[0]==14 for e in old['events']) and any(e[0]==14 for e in new['events'])
                if mode==1:assert any(e[0]==1 for e in old['events']) and any(e[0]==1 for e in new['events'])
            groups.append(dict(variant=names[2*n],full_final_GPR_EFLAGS_DR_and_live_stack_equal=True,
                old_execution_breakpoints=len(cases[2*n,3]['events']),new_execution_breakpoints=len(cases[2*n+1,3]['events'])))
        rows.append(dict(cpu=profile['name'],groups=groups,raw_result=str(path),sha256=p.sha(path)))
    p.dump(OUT/'tests.json',dict(status='PASS',CPUs=rows,total_cases=120,TF_and_fetch_fault_sampling_cap=32,
        complete_routines_run_after_sampling=True,instruction_event_identity_required=False,
        data_fault_scope='Common observer store after full outer routine return, then transparent #PF/IRET retry.',
        hardware_breakpoint_limit='Some486 models do not deliver the configured hardware breakpoint; coverage is reported per CPU.',ISO_changes=0))
    print('V57 DIAGNOSTIC DEBUG/FAULT PASS120 cases,5 CPUs; full completion after bounded TF/fetch sampling')
if __name__=='__main__':
    action=sys.argv[1]
    if action=='build':configure();a.lab.build()
    elif action=='summarize':summarize()
    else:run(action)
