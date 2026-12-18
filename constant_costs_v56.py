"""Complete emitted sequences, full endpoint snapshots, five hidden PIT runs."""
import inspect,json,statistics,struct,sys
import constant_fold_v56 as f
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
R=f.R;O=f.O;OUT=O/'costs';UNROLL=4;ITERATIONS=1000
PROFILE160=dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal')

def pairs():
    rows=[]
    for window in json.loads((O/'target-proofs.json').read_text())['windows']:
        for alt in window['alternatives']:
            rows.append(dict(id=len(rows),family=window['name'],old=window['old'],new=alt['new'],proof=alt['proof'],
                construction=alt['construction'],original_bytes=window['original_bytes'],new_bytes=alt['bytes']))
    control=f.d.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',0).hex()
    rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
    return rows

def configure():
    if not any(p['name']==PROFILE160['name'] for p in b.PROFILES):b.PROFILES+= [PROFILE160]
    b.BENCH=OUT;b.UNROLL=UNROLL;rows=pairs();byte=lambda x:'.byte '+','.join(str(n) for n in bytes.fromhex(x))
    b.CASES=[(r['family']+'-'+str(r['id']),byte(r['old']),byte(r['new']),ITERATIONS) for r in rows]
    source=inspect.getsource(b.build)
    for before,after in [('mov ebp,eax;','mov [0x82004],eax;'),('mov eax,ebp;','mov eax,[0x82004];'),
        ('mov ecx,{iterations}','mov ebp,{iterations}'),('dec ecx;jnz','dec ebp;jnz'),
        ('mov dword ptr [esi],0;mov edx,0x76543210;','mov dword ptr [0x82000],0;mov edx,0x76543210;mov ebx,0xdeadbeef;mov ecx,0x13579bdf;mov esi,0x87654321;mov edi,0x10203040;'),
        ('mov edi,eax;call clock','mov [0x82008],edx;mov edi,eax;call clock'),('mov eax,[esi];','mov eax,[0x82008];')]:
        assert source.count(before)==1,before;source=source.replace(before,after)
    exec(compile(source,'v56-whole-sequence-PIT','exec'),b.__dict__)
    def transform(program):
        for case in range(len(rows)):
            for sample in range(16):
                tag=f'c{case}b{sample}loop';needle='dec ebp;jnz '+tag
                address=0x92000+36*(case*16+sample)
                capture=''.join('mov dword ptr ['+hex(address+4*n)+'],'+reg+';' for n,reg in enumerate(['eax','ebx','ecx','edx','esi','edi','ebp','esp']))
                capture+='pushfd;pop dword ptr ['+hex(address+32)+'];'
                assert program.count(needle)==1;program=program.replace(needle,capture+needle)
        return program
    b.PROGRAM_TRANSFORM=transform
    return rows

def build():
    rows=configure();b.build();f.s.v.dump(OUT/'pairs.json',dict(pairs=rows,scope='Complete register-only slices; original memory spill preceding twice28 is preserved but not included in timing.'))

def summary(data):
    result=b.summarize(data)
    if result['benchmark_marker']=='0x24b0d00d':
        for row in result['microbench']:
            values=struct.unpack_from('<9I',data,0x92000+36*(row['case']*16+row['block']))
            row['full_endpoint']=dict(zip(['eax','ebx','ecx','edx','esi','edi','ebp','esp','EFLAGS'],map(hex,values)))
    return result

def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=R;code=inspect.getsource(private.main)
    code=code.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(code,'v56-invisible-86Box-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-constant-v56-costs-'+name,'90']
    private.main(vm_dir=OUT/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)

def summarize():
    forms=configure();rows=[];signatures={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0,'amd-am5x86-160':0x4e0}
    for profile in b.PROFILES:
        path=R/'reports'/('win2000-constant-v56-costs-'+profile['name'])/'result.json';result=json.loads(path.read_text())
        assert result['benchmark_marker']=='0x24b0d00d' and result['completed_records']==16*len(forms)
        assert int(result['reset_EDX_signature'],16)==signatures[profile['name']]
        for i,form in enumerate(forms):
            records=[r for r in result['microbench'] if r['case']==i];assert len(records)==16
            assert len({json.dumps(r['full_endpoint'],sort_keys=True) for r in records})==1,(profile['name'],form['family'],'All-register/flag endpoint discrepancy')
            old=statistics.median(r['ticks'] for r in records if r['variant']==0);new=statistics.median(r['ticks'] for r in records if r['variant']==1)
            factor=profile['speed']/(1193182*ITERATIONS*UNROLL)
            rows.append(dict(form,cpu=profile['name'],old_PIT_ticks=old,new_PIT_ticks=new,cycles_saved=(old-new)*factor,
                old_block_cycles=old*factor,new_block_cycles=new*factor,two_tick_resolution=2*factor,
                iterations=ITERATIONS,unroll=UNROLL,samples=16,full_endpoint=records[0]['full_endpoint'],
                raw_result=str(path),raw_result_sha256=f.s.v.sha_file(path)))
    old133=next(r for r in rows if r['family']=='CLOCK_CONTROL' and r['cpu']=='amd-am5x86-133')
    old160=next(r for r in rows if r['family']=='CLOCK_CONTROL' and r['cpu']=='amd-am5x86-160')
    ratio=old133['old_PIT_ticks']/old160['old_PIT_ticks'];expected=160000000/133333333;calibrated=abs(ratio/expected-1)<0.03
    fronts=[]
    for cpu in signatures:
        for family in dict.fromkeys(r['family'] for r in rows if r['family']!='CLOCK_CONTROL'):
            measured=[r for r in rows if r['family']==family and r['cpu']==cpu];base=measured[0];tolerance=base['two_tick_resolution']
            points=[dict(kind='original',bytes=base['original_bytes'],cycles=base['old_block_cycles'],hex=base['old'])]
            points += [dict(kind='candidate',bytes=r['new_bytes'],cycles=base['old_block_cycles']-r['cycles_saved'],hex=r['new'],
                paired_cycles_saved=r['cycles_saved'],raw_new_block_cycles=r['new_block_cycles']) for r in measured]
            front=[a for a in points if not any(b['bytes']<=a['bytes'] and b['cycles']<=a['cycles']+tolerance and
                (b['bytes']<a['bytes'] or b['cycles']<a['cycles']-tolerance) for b in points if b is not a)]
            fastest=min(points,key=lambda a:a['cycles']);compact=min(points,key=lambda a:(a['bytes'],a['cycles']))
            selected=fastest if base['old_block_cycles']-fastest['cycles']>tolerance and (cpu!='amd-am5x86-160' or calibrated) else points[0]
            fronts.append(dict(cpu=cpu,family=family,front=front,fastest=fastest,most_compact=compact,lab_selected=selected,
                hardware_diagnostic_replacement_forbidden=family.startswith('constant-MUL'),production_promoted=False))
    f.s.v.dump(OUT/'results.json',dict(status='PASS',results=rows,Pareto=fronts,
        profile160_calibration=dict(ratio=ratio,expected=expected,within_three_percent=calibrated,physical_hardware_certified=False),
        measurement_kind='86Box interpreter models and PIT; no physical CPU or Windows end-to-end claim',
        common_harness='EBP loop counter, memory timer slot, fixed memory output, full endpoint snapshot before loop DEC, all data-memory/stack instrumentation common to each pair.',
        ISO_changes=0,production_promoted=False))
    print('V56 PIT PASS',len(rows),'pairs;',len(fronts),'Pareto fronts;160MHz',calibrated,flush=True)

if __name__=='__main__':
    if len(sys.argv)==1:build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
