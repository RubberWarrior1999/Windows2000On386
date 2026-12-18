"""Run private PIT pairs with cooperative CPU/RAM leases, no visible windows."""
import concurrent.futures,json,subprocess,sys,time
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';sys.path.insert(0,str(O/'infrastructure'))
from host_resources import Host,bind
def main():
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096)
    def run(name):
        lease=None
        while lease is None:lease=host.acquire(tokens=1,ram_mb=192);time.sleep(1 if lease is None else 0)
        try:
            log=O/'combined-costs'/name/'launcher.log'
            with log.open('w') as stream:
                child=subprocess.Popen([sys.executable,str(R/'combined_costs_v57x.py'),name],stdout=stream,stderr=subprocess.STDOUT,creationflags=0x08000000);bind(host.path,lease,child.pid);code=child.wait()
            assert code==0,(name,code);return dict(cpu=name,log=str(log),exit_code=code)
        finally:host.release(lease)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:rows=list(pool.map(run,['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']))
        (O/'combined-benchmark-dispatch.json').write_text(json.dumps(dict(status='PASS',profiles=rows),indent=2));print('COMBINED BENCHMARKS COMPLETE',flush=True)
    finally:host.close()
if __name__=='__main__':main()
