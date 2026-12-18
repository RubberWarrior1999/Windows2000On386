"""Time the actual complete source helper, including its frame and RET4."""
import argparse,contextlib,gzip,statistics,struct,time
from v66_common import *
import arithmetic100_v66 as A
import dxt_timing_v64 as T
from boot_profiles_v58 import Host

def configure():
    T.OUT=O;T.BENCH=O/'timing';T.put=lambda name,value:save(name,value)
    pe=A.D.pefile.PE(str(A.SOURCE));original=pe.get_data(A.FUNCTION,A.END-A.FUNCTION);alternative=bytearray(original);offset=A.RVA-A.FUNCTION;assert original[offset:offset+24]==A.OLD;alternative[offset:offset+24]=A.NEW
    def wrapper(body,arg):
        assert len(body)<128
        # Push argument, near CALL over the skip JMP, original helper RET4,
        # then skip its inline bytes. The entire loop body is timed.
        return b'\x68'+struct.pack('<I',arg)+b'\xe8\x02\x00\x00\x00\xeb'+bytes([len(body)])+body
    setup_bytes=T.loop_blob(b'',32,1,1024,'carry',False,False,0)[1]
    cases=[dict(family='100-exact24-complete-helper',old=wrapper(original,arg).hex(),new=wrapper(original if control else bytes(alternative),arg).hex(),mode=32,unroll=u,alignment=(A.FUNCTION-setup_bytes-12)&15,reset='carry',tail_fixed=False,capture_iteration=False,control=control,factor='full-helper-PIT-linearity-unroll',operations=ops,input_days=arg) for arg in (0,155000,0xffffffff) for u in (1,4) for ops in (256,1024) for control in (False,True)]
    T.cases=lambda kind:cases
    def symbolic(raw,mode,z,cs):
        blob=bytes.fromhex(raw);assert any(raw in (c['old'],c['new']) for c in cases)
        selected=blob[12+offset:12+offset+24];assert selected in (A.OLD,A.NEW)
        return A.symbolic(selected,'timing_'+hashlib.sha256(selected).hexdigest()[:8],z)[0]
    T.symbolic=symbolic

def run(cpu,tag):
    storage(extra=50<<20,large=True);configure();host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    try:
        deadline=time.monotonic()+120
        while lease is None and time.monotonic()<deadline:
            lease=host.acquire(tokens=1,ram_mb=384)
            if lease is None:time.sleep(1)
        assert lease,'Shared host resource lease unavailable'
        with (O/'timing'/f'100-{cpu}-{tag}.log').open('x',encoding='utf-8') as log,contextlib.redirect_stdout(log):T.run('v66exact100-00',cpu,tag)
    finally:
        if lease:host.release(lease)
        host.close()
    path=R/'reports'/f'dxt-v64-v66exact100-00-{cpu}-{tag}'/'guest-ram.bin'
    if path.exists():
        storage();raw=path.read_bytes();out=path.with_suffix('.bin.gz');out.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(out.read_bytes())==raw;path.unlink()
    print('Full helper PIT completed',cpu,tag,flush=True);storage()

def analyze():
    configure();manifest=read(T.BENCH/'v66exact100-00/manifest.json');rows=[];checks=[]
    for cpu in T.profiles():
        for tag in ('r1','r2'):
            path=R/'reports'/f'dxt-v64-v66exact100-00-{cpu["name"]}-{tag}'/'result.json';result=read(path);assert result['benchmark_marker']=='0x64d00d64' and len(result['records'])==384
            for ci,case in enumerate(manifest['cases']):
                samples=[r for r in result['records'] if r['case']==ci];old=[r for r in samples if not r['variant']];new=[r for r in samples if r['variant']]
                assert len(old)==len(new)==8 and all(0<r['ticks']<32768 for r in samples);assert len({tuple(r['state']) for r in samples})==1,'Full helper state mismatch'
                ot=statistics.median(r['ticks'] for r in old);nt=statistics.median(r['ticks'] for r in new);saving=(ot-nt)*cpu['speed']/1193182/case['operations']
                rows.append(dict(cpu=cpu['name'],cpu_Hz=cpu['speed'],repetition=tag,input_days=case['input_days'],unroll=case['unroll'],operations=case['operations'],control=case['control'],old_ticks=[r['ticks'] for r in old],new_ticks=[r['ticks'] for r in new],saved_cycles_per_helper=saving,source=str(path),source_sha256=sha(path)))
        real=[r['saved_cycles_per_helper'] for r in rows if r['cpu']==cpu['name'] and not r['control']];control=[abs(r['saved_cycles_per_helper']) for r in rows if r['cpu']==cpu['name'] and r['control']]
        checks.append(dict(cpu=cpu['name'],saved_cycles_median=statistics.median(real),saved_cycles_range=[min(real),max(real)],positive_all_conditions=all(x>0 for x in real),control_absolute_max=max(control)))
    save('arithmetic/100-PIT-results.json',dict(source_sha256=A.SOURCE_SHA,rows=rows,CPU_summary=checks,samples=len(rows)*16,PIT_Hz=1193182,physical_measurement=False,Windows_measurement=False,includes='Entire original source helper from hotpatch entry through RET4, argument PUSH, near CALL and skip JMP, loop overhead; identical entry address for both variants in each condition.',formal_scope='Fresh exact24 theorem and real-entry no-DE domain composed with unchanged source prefix/suffix. Concrete complete helper endpoints checked for every timed pair.',formula='delta_ticks*CPU_Hz/1193182/executed_helpers',integration_certificate=False))
    print(checks,flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run','analyze']);p.add_argument('--cpu');p.add_argument('--tag',default='r1');a=p.parse_args();configure()
    if a.action=='build':
        T.build('v66exact100');manifest=read(T.BENCH/'v66exact100-00/manifest.json');manifest['formal_contract']=str(O/'arithmetic/100-exact24.json');manifest['formal_contract_SHA256']=sha(O/'arithmetic/100-exact24.json');save('timing/v66exact100-00/manifest.json',manifest)
    elif a.action=='run':run(a.cpu,a.tag)
    else:analyze()
