"""Exact14 full-window PIT comparison; five CPU models, controlled unroll."""
import argparse,gzip,statistics,time
from v66_common import *
import arithmetic365_v66 as A
import dxt_timing_v64 as T
from boot_profiles_v58 import Host

def configure():
    T.OUT=O;T.BENCH=O/'timing';T.put=lambda name,value:save(name,value)
    T.symbolic=lambda raw,mode,z,cs:A.symbolic(bytes.fromhex(raw),'bench_'+hashlib.sha256(raw.encode()).hexdigest()[:8],z)
    T.cases=lambda kind:[dict(family='365-exact14',old=A.OLD.hex(),new=(A.OLD if control else A.NEW).hex(),mode=32,unroll=u,alignment=8,reset='carry',tail_fixed=False,capture_iteration=False,control=control,factor='PIT-linearity-unroll',operations=ops) for u in (1,2,4,8) for ops in (1024,4096) for control in (False,True)]

def run(cpu,tag):
    storage(extra=50<<20,large=True);configure();host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    try:
        deadline=time.monotonic()+120
        while lease is None and time.monotonic()<deadline:
            lease=host.acquire(tokens=1,ram_mb=384)
            if lease is None:time.sleep(1)
        assert lease,'Shared host resource lease unavailable'
        T.run('v66exact365-00',cpu,tag)
    finally:
        if lease:host.release(lease)
        host.close()
    path=R/'reports'/f'dxt-v64-v66exact365-00-{cpu}-{tag}'/'guest-ram.bin'
    if path.exists():
        raw=path.read_bytes();compressed=path.with_suffix('.bin.gz');compressed.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(compressed.read_bytes())==raw;path.unlink()
    storage()

def analyze():
    configure();manifest=read(T.BENCH/'v66exact365-00/manifest.json');rows=[];checks=[]
    for cpu in T.profiles():
        for tag in ('r1','r2'):
            path=R/'reports'/f'dxt-v64-v66exact365-00-{cpu["name"]}-{tag}'/'result.json'
            result=read(path);assert result['benchmark_marker']=='0x64d00d64';assert len(result['records'])==16*len(manifest['cases'])
            for ci,case in enumerate(manifest['cases']):
                samples=[r for r in result['records'] if r['case']==ci];old=[r for r in samples if r['variant']==0];new=[r for r in samples if r['variant']==1]
                assert len(old)==len(new)==8 and all(0<r['ticks']<32768 for r in samples)
                assert len({tuple(r['state']) for r in samples})==1,'Endpoint mismatch'
                ot=statistics.median(r['ticks'] for r in old);nt=statistics.median(r['ticks'] for r in new);cycles=(ot-nt)*cpu['speed']/1193182/case['operations']
                rows.append(dict(cpu=cpu['name'],cpu_Hz=cpu['speed'],repetition=tag,unroll=case['unroll'],operations=case['operations'],control=case['control'],old_ticks_median=ot,new_ticks_median=nt,saved_cycles_per_window=cycles,old_ticks=[r['ticks'] for r in old],new_ticks=[r['ticks'] for r in new],source=str(path),source_sha256=sha(path)))
        actual=[r for r in rows if r['cpu']==cpu['name'] and not r['control']];controls=[r for r in rows if r['cpu']==cpu['name'] and r['control']]
        checks.append(dict(cpu=cpu['name'],positive_all_conditions=all(r['saved_cycles_per_window']>0 for r in actual),saved_cycles_median=statistics.median(r['saved_cycles_per_window'] for r in actual),saved_cycles_range=[min(r['saved_cycles_per_window'] for r in actual),max(r['saved_cycles_per_window'] for r in actual)],control_absolute_max=max(abs(r['saved_cycles_per_window']) for r in controls)))
    save('arithmetic/365-PIT-results.json',dict(rows=rows,CPU_summary=checks,measurement_kind='86Box5.2 model, PIT1193182Hz; not physical hardware or Windows speed',formula='(median_old_ticks-median_new_ticks)*CPU_Hz/PIT_Hz/executed_windows',unroll_confound_control='Four unroll factors at constant1024/4096 windows; balanced interleaving, identical14byte bodies, same alignment8 and loop tails; old/old controls',samples=len(rows)*16,integration_certificate=False))
    print(checks,flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run','analyze']);p.add_argument('--cpu');p.add_argument('--tag',default='r1');a=p.parse_args();configure()
    if a.action=='build':T.build('v66exact365')
    elif a.action=='run':run(a.cpu,a.tag)
    else:analyze()
