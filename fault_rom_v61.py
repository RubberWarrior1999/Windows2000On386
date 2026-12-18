"""Private actual #PF/#DB delivery and IRET resumes, no Windows media."""
import argparse,inspect,struct,sys
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
import arithmetic_faults_v57 as inherited
from full_helper_costs_v61 import CPUS

def configure(cpu):
    programs=[];seeds=[];families=[]
    forms=[('NTOSKRNL-both-sites','0fc1018d4508','01018d4508'),('NWLNKSPX','f00fc1018bc2','f001018bc2'),('TCPIP','f00fc101b8f72b0000','f00101b8f72b0000')]
    for name,old,new in forms:
        for raw in [new if cpu=='am386-dx40' else old,new]:
            programs.append(bytes.fromhex(raw)+inherited.p.asm('mov [0x87000],eax'))
            seeds.append('mov eax,0x12345678;mov ecx,0x87008;mov edx,0x76543210;mov ebx,0xdeadbeef;mov ebp,0x88000;mov esi,0x87654321;mov edi,0x3456789a;');families.append(name)
    directory=OUT/('fault-ROM-'+cpu);inherited.configure((programs,seeds,families,directory));lab=inherited.lab;assemble=lab.core.assemble
    def instrument(code,address):
        if 'mov dword ptr [0x87000],0;' in code:
            code=code.replace('mov dword ptr [0x87000],0;','mov dword ptr [0x87000],0;mov dword ptr [0x87008],0x10203040;')
            for n in range(24):
                buffer=0x100000+n*0x4000;needle=f'mov [{buffer+0x302c}],eax;popad;popfd;';assert code.count(needle)==1
                code=code.replace(needle,f'mov [{buffer+0x302c}],eax;mov eax,[0x87008];mov [{buffer+0x3030}],eax;popad;popfd;')
        return assemble(code,address)
    lab.core.assemble=instrument
    return lab,directory

def summary(data):
    result=inherited.lab.summary(data)
    for row in result['exception_cases']:row['target_memory']=struct.unpack_from('<I',data,row['buffer']+0x3030)[0]
    return result

def run(cpu):
    lab,directory=configure(cpu);import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(inherited.NT4/'emulator52/86Box.exe'))+')')
    source=source.replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,','            if not candidates:continue\n            assert len(candidates)==1,')
    exec(compile(source,'v61-private-fault-launcher','exec'),private.__dict__);sys.argv=[sys.argv[0],'win2000-v61-fault-'+cpu,'180'];private.main(vm_dir=directory/cpu,summary_fn=summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=cpu)

def analyze():
    rows=[]
    for cpu in CPUS:
        path=R/'reports'/('win2000-v61-fault-'+cpu)/'result.json';value=read(path);cases={(r['variant'],r['mode']):r for r in value['exception_cases']};tests=[]
        for family in range(3):
            for mode in [1,2,3,4]:
                a=cases.get((family*2,mode));b=cases.get((family*2+1,mode));ok=bool(a and b and a['endpoint']==b['endpoint'] and a['target_memory']==b['target_memory'])
                pfa=[e for e in a['events'] if e[0]==14] if a else [];pfb=[e for e in b['events'] if e[0]==14] if b else []
                # Data PF context excludes changed instruction length; fault is at the same first RMW PC.
                if mode==4:ok=ok and bool(pfa) and bool(pfb) and pfa==pfb
                if mode==2:ok=ok and bool(pfa) and bool(pfb)
                tests.append(dict(family=family,mode=mode,passed=ok,old_data_PF=pfa if mode==4 else None,new_data_PF=pfb if mode==4 else None,old_events=len(a['events']) if a else None,new_events=len(b['events']) if b else None))
        rows.append(dict(CPU=cpu,marker=value['benchmark_marker'],completed=value['completed_cases'],tests=tests,passed=value['benchmark_marker']=='0x24b0d00d' and all(t['passed'] for t in tests),native_XADD_reference_available=cpu!='am386-dx40',raw_result=str(path),sha256=sha(path.read_bytes())))
    put('actual-fault-results.json',dict(rows=rows,passed=all(r['passed'] for r in rows),scope='Actual emulator #PF/#DB and IRET. 386 runs compatible ADD recovery/control only; native XADD comparison uses each 486 profile independently. No NT COW, concurrent mapper, stack exhaustion or Windows unwind certification.',modes={1:'TF',2:'instruction fetch PF',3:'execution breakpoint',4:'data RMW nonpresent PF'},new_integration_certificates=0))
    print('FAULT ROM',[(r['CPU'],r['passed']) for r in rows],flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu');a=ap.parse_args()
    if a.action=='build':configure(a.cpu)[0].build()
    elif a.action=='run':run(a.cpu)
    else:analyze()
