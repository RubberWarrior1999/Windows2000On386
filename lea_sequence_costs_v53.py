"""Whole-block PIT timings; endpoint-only fusions never receive strict approval."""
import inspect,json,sys,statistics
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=v.R/'reports/lea-sequences-v53/costs'
def raw(s):return '.byte '+','.join(str(x) for x in bytes.fromhex(s))
def cases():
    report=json.loads((v.R/'reports/lea-sequences-v53/synthesis.json').read_text());rows=[]
    names=['LEA+LEA','LEA+ADD','LEA+IMUL','SHL+LEA','partial16-modular','zero-known-strict','reuse-prior-result','LEA+MOV-dead-intermediate']
    for name in names:
        f=next(x for x in report['families'] if x['family']==name)
        if name=='zero-known-strict':a=next(x for x in f['alternatives'] if x['strict_proved'] and x['new'].endswith('8d4300'))
        elif name=='reuse-prior-result':a=next(x for x in f['alternatives'] if x['strict_proved'] and x['new']!=f['old'])
        else:a=min(f['alternatives'],key=lambda x:(len(bytes.fromhex(x['new'])),x['new']))
        rows.append(dict(name=name,old=f['old'],new=a['new'],strict_boundary_proof=a['strict_proved'],
            endpoint_proof=a['endpoint_proved'],instruction_lengths_preserved=a['same_boundaries'],
            theoretical_bytes_saved=a['theoretical_bytes_saved'],control_only=False))
    f=next(x for x in rows if x['name']=='LEA+LEA');padded=f['new']+'90'*(len(bytes.fromhex(f['old']))-len(bytes.fromhex(f['new'])))
    rows.append(dict(name='fusion-with-NOP-control',old=f['old'],new=padded,strict_boundary_proof=False,
        endpoint_proof=True,instruction_lengths_preserved=False,theoretical_bytes_saved=0,control_only=True))
    return rows
def configure():
    rows=cases();b.BENCH=OUT;b.CASES=[(r['name'],raw(r['old']),raw(r['new']),5000) for r in rows]
    source=inspect.getsource(b.build)
    for old,new in [('mov ebp,eax;','mov [0x82004],eax;'),('mov eax,ebp;','mov eax,[0x82004];'),
        ('mov dword ptr [esi],0;','mov dword ptr [0x82000],0;'),('mov eax,[esi];','mov eax,[0x82000];'),
        ('mov edx,0x76543210;','mov edx,0x76543210;mov ebx,0xdeadbeef;mov esi,0x87654321;mov ebp,0x23456789;')]:
        assert source.count(old)==1;source=source.replace(old,new)
    exec(compile(source,'v53-whole-sequence-PIT-ROM','exec'),b.__dict__);return b
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v53-cost-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-lea-sequence-v53-costs-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
def summarize():
    configure();forms=cases();meta=json.loads((OUT/'manifest.json').read_text());rows=[]
    for p in b.PROFILES:
        path=v.R/'reports'/('win2000-lea-sequence-v53-costs-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==len(forms)*16
        assert int(r['reset_EDX_signature'],16)=={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}[p['name']]
        for i,c in enumerate(forms):
            records=[x for x in r['microbench'] if x['case']==i];assert len(records)==16
            assert len({(x['result'],x['memory']) for x in records})==1,(p['name'],c['name'])
            old=statistics.median(x['ticks'] for x in records if x['variant']==0);new=statistics.median(x['ticks'] for x in records if x['variant']==1)
            saved=(old-new)*p['speed']/(1193182*80000);resolution=2*p['speed']/(1193182*80000)
            rows.append(dict(c,cpu=p['name'],old_PIT_ticks=old,new_PIT_ticks=new,emulated_cycles_saved=saved,
                two_PIT_tick_resolution_cycles=resolution,strict_and_model_profitable=c['strict_boundary_proof'] and saved>resolution,
                original_profile_retained=not(c['strict_boundary_proof'] and saved>resolution),
                samples=16,executions_per_sample=80000,EAX_checksum=hex(records[0]['result']),
                full_register_endpoint_proof='Separate universal SMT and independent execution, not just this checksum',
                result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,ROM_sha256=meta['rom_sha256'],
        measurement='86Box 5.2 interpreter plus PIT. Whole sequence, common source setup outside the timing loop; common EAX reseed per unrolled operation. Prefixes, SIB, dependency chains and NOP controls execute in the measured block.',
        no_added_memory_or_stack_in_candidates=True,no_candidate_jumps_or_trampolines=True,
        documented_manual_cycles='Separate previous Intel80386 baseline references; not added together as a substitute for measured whole-block timing.',
        Windows_throughput_measured=False,production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
    print('SEQUENCE PIT PASS',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
