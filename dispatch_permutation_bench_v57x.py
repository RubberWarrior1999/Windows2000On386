"""Cooperative heterogeneous benchmark stage, sharing v27 host leases."""
import concurrent.futures,json,subprocess,sys,time
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';sys.path.insert(0,str(O/'infrastructure'))
from host_resources import Host,bind
PROFILES=['intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
def main():
    bank=sys.argv[1] if len(sys.argv)>1 else 'original';profiles=(['am386-dx40']+PROFILES) if bank=='direct' else PROFILES
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096)
    def run(name):
        lease=None
        while lease is None:lease=host.acquire(tokens=1,ram_mb=192);time.sleep(1 if lease is None else 0)
        try:
            path=O/('real-permutation-direct-costs' if bank=='direct' else 'real-permutation-costs')/name/'launcher.log'
            with path.open('w') as stream:
                child=subprocess.Popen([sys.executable,str(R/'real_permutation_costs_v57x.py'),name,bank],stdout=stream,stderr=subprocess.STDOUT,creationflags=0x08000000)
                bind(host.path,lease,child.pid);code=child.wait()
            assert code==0,(name,code);return dict(cpu=name,exit_code=code,shared_host_lease=True,log=str(path))
        finally:host.release(lease)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:rows=list(pool.map(run,profiles))
        (O/('permutation-benchmark-direct-dispatch.json' if bank=='direct' else 'permutation-benchmark-dispatch.json')).write_text(json.dumps(dict(status='PASS',profiles=rows),indent=2));print('SOURCE-SPECIFIC PERMUTATION BENCHMARKS COMPLETE',bank,flush=True)
    finally:host.close()
if __name__=='__main__':main()
