"""Per-CPU MOV encoding costs, including shorter forms rejected by layout."""
import inspect,json,sys,statistics
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=v.R/'reports/lea-mov-v52/costs'
def raw(s):return '.byte '+','.join(str(x) for x in bytes.fromhex(s))
FORMS=[('absolute-C7-same6','8d0578563412','c7c078563412'),
    ('absolute-B8-shorter5','8d0578563412','b878563412'),('base-MOV89-same2','8d06','89f0'),
    ('base-MOV8B-same2','8d06','8bc6'),('noindex-SIB-shorter','8d0426','89f0'),
    ('disp0-shorter','8d4600','89f0'),('partial16-same3','668d06','6689f0'),
    ('addr16-absolute-B8-same5','678d063412','b834120000')]
def configure():
    b.BENCH=OUT;b.CASES=[(n,raw(a),raw(c),5000) for n,a,c in FORMS]
    source=inspect.getsource(b.build)
    for old,new in [('mov ebp,eax;','mov [0x82004],eax;'),('mov eax,ebp;','mov eax,[0x82004];'),
        ('mov dword ptr [esi],0;','mov dword ptr [0x82000],0;'),('mov eax,[esi];','mov eax,[0x82000];'),
        ('mov edx,0x76543210;','mov edx,0x76543210;mov ebx,0x300;mov esi,0x12345678;mov ebp,0x500;')]:
        assert source.count(old)==1;source=source.replace(old,new)
    exec(compile(source,'v52-PIT-ROM','exec'),b.__dict__);return b
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v52-cost-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea-mov-v52-costs-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
def summarize():
    configure();meta=json.loads((OUT/'manifest.json').read_text());rows=[]
    for p in b.PROFILES:
        path=v.R/'reports'/('win2000-lea-mov-v52-costs-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==128
        assert int(r['reset_EDX_signature'],16)=={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}[p['name']]
        for i,c in enumerate(meta['cases']):
            records=[x for x in r['microbench'] if x['case']==i];assert len(records)==16
            assert len({(x['result'],x['memory']) for x in records})==1,(p['name'],c['name'])
            old=statistics.median(x['ticks'] for x in records if x['variant']==0);new=statistics.median(x['ticks'] for x in records if x['variant']==1)
            rows.append(dict(cpu=p['name'],form=c['name'],old=FORMS[i][1],new=FORMS[i][2],
                same_size=len(bytes.fromhex(FORMS[i][1]))==len(bytes.fromhex(FORMS[i][2])),
                old_PIT_ticks=old,new_PIT_ticks=new,emulated_cycles_saved=(old-new)*p['speed']/(1193182*80000),
                samples=16,executions_per_sample=80000,checksum_equal=True,result_EAX=hex(records[0]['result']),
                result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,ROM_sha256=meta['rom_sha256'],
        methodology='86Box 5.2 interpreter with paired PIT; not documented clock tables, physical hardware or Windows throughput.',
        shortened_forms='Measured as cost controls only; rejected by strict instruction-size/boundary policy.',
        production_sites_admitted=0,all_media_unchanged=True))
    print('LEA MOV PIT PASS',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
