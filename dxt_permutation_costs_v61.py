"""Locally proved permutation contexts and independent five-profile PIT costs."""
import argparse,inspect,json,statistics,sys
from contracts_v61 import OUT,put,prove,execute
from active_helpers_v58 import R,read,sha,dependency
import constant_costs_v56 as c
from validate_movzx_boundary_v46 import NT4
DIR=OUT/'DXTMSFT/permutation-PIT'
FORMS=[('EAX-ECX-short','87c8','91'),('EAX-EDX-short','87d0','92'),('ECX-EDX-via-EAX','87d1','919291'),('MOV-temp-redefined','89c289c889d1ba00000000','91ba00000000'),('AX-CX-in-USE32','6687c8','6691'),('CLOCK_CONTROL','89d083c00183e80131d031d039f1','89d083c00183e80131d031d039f1')]

def configure():
    c.O=DIR;c.OUT=DIR/'rom';c.ITERATIONS=500;c.UNROLL=2
    rows=[dict(id=n,family=name,old=old,new=new,original_bytes=len(bytes.fromhex(old)),new_bytes=len(bytes.fromhex(new))) for n,(name,old,new) in enumerate(FORMS)]
    c.pairs=lambda:rows;c.configure();return rows

def build():
    rows=configure();z=dependency('z3');cs=dependency('capstone');import flag_grammar as G
    for r in rows:r['proof']=prove('permutation-PIT-'+r['family'],G.different(execute(r['old'],z,cs),execute(r['new'],z,cs),z),z,dict(mode='USE32',full_GPR=True,flags='all modeled plus preserved control flags',temporary='EDX is redefined to zero before the endpoint in MOV-temp-redefined; not assumed dead elsewhere'),'unsat')
    c.b.build();put('DXTMSFT/permutation-PIT/pairs.json',dict(rows=rows,semantic_scope='Register-only contexts. AX operand prefixes are measured in USE32, not a USE16 timing claim. These costs do not certify applying a register swap to DXT stack memory.'))

def run(cpu):
    configure();import boot_86box_private_v14 as private
    private.ROOT=R;text=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    text=text.replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,','            if not candidates:continue\n            assert len(candidates)==1,')
    exec(compile(text,'DXT-permutation-private-PIT','exec'),private.__dict__);sys.argv=[sys.argv[0],'win2000-v61-permutation-'+cpu,'90'];private.main(vm_dir=c.OUT/cpu,summary_fn=c.summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=cpu)

def analyze():
    forms=configure();rows=[];sig=[0x308,0x433,0x483,0x4e0,0x4e0]
    for profile,expected in zip(c.b.PROFILES,sig):
        path=R/'reports'/('win2000-v61-permutation-'+profile['name'])/'result.json';value=read(path);assert value['benchmark_marker']=='0x24b0d00d' and value['completed_records']==len(forms)*16;assert int(value['reset_EDX_signature'],16)==expected
        for n,form in enumerate(forms):
            samples=[r for r in value['microbench'] if r['case']==n];assert len({json.dumps(s['full_endpoint'],sort_keys=True) for s in samples})==1
            a=[r['ticks'] for r in samples if r['variant']==0];b=[r['ticks'] for r in samples if r['variant']==1];factor=profile['speed']/(1193182*1000);assert max(a+b)<60000
            rows.append(dict(form,CPU=profile['name'],cycles_saved=(statistics.median(a)-statistics.median(b))*factor,interval=[(min(a)-max(b)-2)*factor,(max(a)-min(b)+2)*factor],old_ticks=a,new_ticks=b,old_cycles=statistics.median(a)*factor,new_cycles=statistics.median(b)*factor,raw_result=str(path),sha256=sha(path.read_bytes()),integration_certificate=None))
    a=next(r for r in rows if r['family']=='CLOCK_CONTROL' and r['CPU']=='amd-am5x86-133');b=next(r for r in rows if r['family']=='CLOCK_CONTROL' and r['CPU']=='amd-am5x86-160');ratio=statistics.median(a['old_ticks'])/statistics.median(b['old_ticks'])
    put('DXTMSFT/permutation-PIT/results.json',dict(rows=rows,profile160_ratio=ratio,profile160_expected_ratio=160000000/133333333,profile160_calibrated=abs(ratio/(160000000/133333333)-1)<.03,measurement='86Box interpreter/PIT1193182Hz, whole listed windows, 500 iterations x2 unroll, 16 ABBA samples; no Windows/hardware claim',new_integration_certificates=0))
    print('Permutation PIT:',len(rows),'complete comparisons; full endpoints equal',flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu');args=ap.parse_args();run(args.cpu) if args.action=='run' else globals()[args.action]()
