"""Actual complete helper: strict reference versus compacted maxperf, PIT."""
import inspect,json,sys,statistics
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=v.R/'reports/maxperf-v54/costs'
WORDS=[0,0xffff,0x0400,0x1b00]
def configure():
    row=json.loads((v.R/'reports/maxperf-v54/component.json').read_text());old=v.d.pefile.PE(row['source']);new=v.d.pefile.PE(row['path'])
    end=max(x['old_rva']+len(bytes.fromhex(x['old'])) for x in row['instructions']);start=row['function_entry_rva']
    strict=bytearray(old.get_data(start,end-start));strict[0x4119-start:0x411b-start]=bytes.fromhex('0fb7')
    compact=new.get_data(start,end-start)
    b.BENCH=OUT;b.UNROLL=8
    b.CASES=[('control-%04x'%w,'push %d;call strict_function;add esp,4'%w,'push %d;call compact_function;add esp,4'%w,500) for w in WORDS]
    source=inspect.getsource(b.build)
    for a,c in [('mov ecx,{iterations}','mov ebx,{iterations}'),('dec ecx;jnz','dec ebx;jnz')]:assert source.count(a)==1;source=source.replace(a,c)
    # Embed complete original relative layout, including out-of-line tails.
    literal=lambda blob:'.byte '+','.join(str(x) for x in blob)+';'
    align=';.balign 16,0;.byte '+','.join(['0']*12)+';'
    b.PROGRAM_TRANSFORM=lambda code:code+align+'strict_function:'+literal(strict)+align+'compact_function:'+literal(compact)
    exec(compile(source,'v54-full-function-PIT','exec'),b.__dict__);return b
def run(name):
    configure();import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v54-private-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-maxperf-v54-costs-r2-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
def summarize():
    configure();meta=json.loads((OUT/'manifest.json').read_text());rows=[]
    for p in b.PROFILES:
        path=v.R/'reports'/('win2000-maxperf-v54-costs-r2-'+p['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==64
        assert int(r['reset_EDX_signature'],16)=={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}[p['name']]
        for i,word in enumerate(WORDS):
            records=[x for x in r['microbench'] if x['case']==i];assert len({(x['result'],x['memory']) for x in records})==1
            old=statistics.median(x['ticks'] for x in records if x['variant']==0);new=statistics.median(x['ticks'] for x in records if x['variant']==1)
            rows.append(dict(cpu=p['name'],control_word=hex(word),strict_PIT_ticks=old,maxperf_PIT_ticks=new,
                emulated_cycles_saved_per_call=(old-new)*p['speed']/(1193182*4000),
                samples=16,whole_function_calls_per_sample=4000,includes_stack_call_return_and_internal_branches=True,
                result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,ROM_sha256=meta['rom_sha256'],
        reference='Actual strict-v47 MOVZX form applied to first site; original full helper otherwise unchanged.',
        candidate='Actual compacted v54 helper with both masks fused and all internal relative branches retargeted.',
        alignment='Both function entries aligned to low nibble0xC, matching original RVA0x40DC. Alignment bytes are outside all executed paths.',
        measurement='86Box interpreter plus PIT; no manual-cycle substitution or Windows throughput claim.',
        production_promoted=False,ISO_changes=0))
    print('MAXPERF FULL FUNCTION PIT PASS',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
