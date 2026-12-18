"""Five independent CPU profiles: full programs and a measured Pareto front."""
import inspect,json,sys,statistics
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
O=v.R/'reports/superopt-v55';OUT=O/'costs'
PROFILE160=dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal')
def pairs():
    report=json.loads((O/'merged-catalog.json').read_text());rows=[]
    names=['three-LEA','IMUL45','IMUL135','IMUL-negative15','MUL32-full64','MUL16-full32','MUL8-full16','no-LEA-boolean','chain16','whole-block22']
    for name in names:
        w=next(r for r in report['windows'] if r['name']==name);alts=w['alternatives']
        if not alts:continue
        if name=='MUL32-full64':
            selected=[]
            for kind in ['SSA_WIDE_SHIFT_MOVE_HIGH_FIRST','SSA_WIDE_SHLD_ZERO_EXTEND']:
                choices=[a for a in alts if a['construction']==kind and any(x=='add eax, eax' for x in a['asm'])]
                if choices:selected.append(min(choices,key=lambda a:a['bytes']))
        elif name=='IMUL135':selected=alts[:2]
        else:selected=[min(alts,key=lambda a:(a['bytes'],a['instructions'],a['new']))]
        for a in selected:rows.append(dict(id=len(rows),family=name,old=w['original'],new=a['new'],proof=a['proof'],
            construction=a['construction'],original_bytes=len(bytes.fromhex(w['original'])),new_bytes=a['bytes']))
    control=v.d.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',0).hex()
    rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control)),control_only=True))
    return rows
def configure():
    if not any(p['name']==PROFILE160['name'] for p in b.PROFILES):b.PROFILES=b.PROFILES+[PROFILE160]
    b.BENCH=OUT;b.UNROLL=8;rows=pairs();byte=lambda x:'.byte '+','.join(str(n) for n in bytes.fromhex(x))
    b.CASES=[(r['family']+'-'+str(r['id']),byte(r['old']),byte(r['new']),500) for r in rows]
    source=inspect.getsource(b.build)
    for a,c in [('mov ebp,eax;','mov [0x82004],eax;'),('mov eax,ebp;','mov eax,[0x82004];'),
        ('mov ecx,{iterations}','mov ebp,{iterations}'),('dec ecx;jnz','dec ebp;jnz'),
        ('mov edi,eax;call clock','mov [0x82008],edx;mov edi,eax;call clock'),
        ('mov eax,[esi];','mov eax,[0x82008];'),('mov edx,0x76543210;','mov edx,0x76543210;mov ebx,0xdeadbeef;')]:
        assert source.count(a)==1;source=source.replace(a,c)
    exec(compile(source,'v55-complete-program-PIT-ROM','exec'),b.__dict__);return b
def build():
    configure().build();v.dump(OUT/'pairs.json',dict(pairs=pairs(),scope='Synthetic proved complete sequences; not placed Windows basic blocks.'))
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v55-five-profile-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-superopt-v55-costs-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
def summarize():
    configure();forms=pairs();meta=json.loads((OUT/'manifest.json').read_text());rows=[]
    signatures={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0,'amd-am5x86-160':0x4e0}
    for p in b.PROFILES:
        path=v.R/'reports'/('win2000-superopt-v55-costs-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==16*len(forms)
        assert int(r['reset_EDX_signature'],16)==signatures[p['name']]
        for i,form in enumerate(forms):
            records=[x for x in r['microbench'] if x['case']==i];assert len(records)==16
            assert len({(x['result'],x['memory']) for x in records})==1,(p['name'],form['family'],'EAX/EDX mismatch')
            old=statistics.median(x['ticks'] for x in records if x['variant']==0);new=statistics.median(x['ticks'] for x in records if x['variant']==1)
            factor=p['speed']/(1193182*4000);resolution=2*factor
            rows.append(dict(form,cpu=p['name'],configured_Hz=p['speed'],old_PIT_ticks=old,new_PIT_ticks=new,
                cycles_saved=(old-new)*factor,old_block_cycles=old*factor,new_block_cycles=new*factor,
                two_tick_resolution=resolution,samples=16,executions_per_sample=4000,
                EAX=hex(records[0]['result']),EDX=hex(records[0]['memory']),
                result=str(path),result_sha256=v.sha_file(path)))
    calibration=[x for x in rows if x['family']=='CLOCK_CONTROL'];a=next(x for x in calibration if x['cpu']=='amd-am5x86-133');c=next(x for x in calibration if x['cpu']=='amd-am5x86-160')
    ratio=a['old_PIT_ticks']/c['old_PIT_ticks'];expected=160000000/133333333;calibrated=abs(ratio/expected-1)<0.03
    fronts=[]
    for cpu in signatures:
        for family in dict.fromkeys(x['family'] for x in rows if x['family']!='CLOCK_CONTROL'):
            measured=[x for x in rows if x['cpu']==cpu and x['family']==family];baseline=measured[0]
            alternatives=[dict(bytes=baseline['original_bytes'],cycles=baseline['old_block_cycles'],code=baseline['old'],kind='original')]
            alternatives += [dict(bytes=x['new_bytes'],cycles=baseline['old_block_cycles']-x['cycles_saved'],
                raw_measured_block_cycles=x['new_block_cycles'],normalized_from_own_paired_delta=True,
                code=x['new'],kind='generated') for x in measured]
            tolerance=baseline['two_tick_resolution'];front=[]
            for candidate in alternatives:
                dominated=any(other['bytes']<=candidate['bytes'] and other['cycles']<=candidate['cycles']+tolerance and
                    (other['bytes']<candidate['bytes'] or other['cycles']<candidate['cycles']-tolerance) for other in alternatives if other is not candidate)
                if not dominated:front.append(candidate)
            fastest=min(alternatives,key=lambda x:x['cycles']);compact=min(alternatives,key=lambda x:(x['bytes'],x['cycles']))
            selection=fastest if baseline['old_block_cycles']-fastest['cycles']>tolerance and (cpu!='amd-am5x86-160' or calibrated) else alternatives[0]
            fronts.append(dict(cpu=cpu,family=family,front=front,fastest=fastest,most_compact=compact,
                selected_for_reproducible_model_performance=selection,original_kept_if_gain_not_over_resolution=selection['kind']=='original',
                whole_program_measured=True,profile160_calibrated=calibrated if cpu=='amd-am5x86-160' else None,
                definitive_Windows_selection=False,production_promoted=False))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,Pareto=fronts,ROM_sha256=meta['rom_sha256'],
        profile160=dict(configured_MHz=160,bus_MHz=40,multiplier=4,reset_signature='0x4e0',
            calibration_tick_ratio=ratio,expected_ratio=expected,within_three_percent=calibrated,physical_overclock_certified=False),
        methodology='Paired PIT, complete emitted programs including prefixes/SIB/dependencies. EBP is an independent loop counter. EAX and EDX results both checked. Common input reseed and timer overhead remain in block-cycle totals; differences share identical harness.',
        measurement_kind='86Box models only, not physical hardware or global Windows throughput',
        programs_placed_in_Windows=False,production_promoted=False,ISO_changes=0))
    print('SUPEROPT PIT',len(rows),'measurements;',len(fronts),'Pareto fronts;160MHz calibration',calibrated,flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
