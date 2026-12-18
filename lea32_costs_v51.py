"""LEA32 conditional same-size prototypes with feasible source ranges."""
import inspect,json,sys,statistics
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=v.R/'reports/lea32-address-v51/costs'
def raw(s):return '.byte '+','.join(str(x) for x in bytes.fromhex(s))
def configure():
    b.BENCH=OUT
    forms=[('BX+SI-SIB','678d00','8d0433'),('BP+SI-SIB','678d02','8d042e'),
        ('BX-disp0','678d07','8d4300'),('BX-noindex-SIB','678d07','8d0423'),
        ('BX+SI-disp8-negative','678d4080','8d443380'),('BP-disp8-negative','678d46ff','8d4425ff')]
    b.CASES=[(n,raw(a),raw(c),5000) for n,a,c in forms]
    source=inspect.getsource(b.build)
    for old,new in [('mov ebp,eax;','mov [0x82004],eax;'),('mov eax,ebp;','mov eax,[0x82004];'),
        ('mov dword ptr [esi],0;','mov dword ptr [0x82000],0;'),('mov eax,[esi];','mov eax,[0x82000];'),
        ('mov edx,0x76543210;','mov edx,0x76543210;mov ebx,0x300;mov esi,0x200;mov ebp,0x500;')]:
        assert source.count(old)==1;source=source.replace(old,new)
    exec(compile(source,'v51-PIT-ROM','exec'),b.__dict__);return b
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v51-cost-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea32-v51-costs-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
def summarize():
    configure();meta=json.loads((OUT/'manifest.json').read_text());rows=[]
    for p in b.PROFILES:
        path=v.R/'reports'/('win2000-lea32-v51-costs-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==96
        assert int(r['reset_EDX_signature'],16)=={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}[p['name']]
        for i,c in enumerate(meta['cases']):
            records=[x for x in r['microbench'] if x['case']==i];assert len(records)==16
            assert len({(x['result'],x['memory']) for x in records})==1,(p['name'],c['name'])
            old=statistics.median(x['ticks'] for x in records if x['variant']==0);new=statistics.median(x['ticks'] for x in records if x['variant']==1)
            rows.append(dict(cpu=p['name'],form=c['name'],old_PIT_ticks=old,new_PIT_ticks=new,
                emulated_cycles_saved=(old-new)*p['speed']/(1193182*80000),samples=16,
                executions_per_sample=80000,result_EAX=hex(records[0]['result']),checksum_equal=True,
                result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,ROM_sha256=meta['rom_sha256'],
        methodology='86Box 5.2 interpreter, paired PIT; not physical hardware or Windows throughput.',
        sources=dict(EBX='300',ESI='200',EBP='500'),all_measured_preconditions_satisfied=True,
        production_sites_admitted=0,all_media_unchanged=True))
    print('LEA32 PIT PASS',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
