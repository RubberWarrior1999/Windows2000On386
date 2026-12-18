"""Run the isolated selector ROMs with shared host resource leases."""
import concurrent.futures,json,subprocess,sys,time
from engquery_cpu_rom_v57x import R,OUT,ROM,PROFILES,collect
sys.path.insert(0,str(R/'reports/performance-v57/extension/infrastructure'))
from host_resources import Host,bind

def main():
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096)
    def one(profile):
        name=profile['name'];lease=None;waiting=False
        while lease is None:
            lease=host.acquire(tokens=1,ram_mb=192)
            if lease is None:
                if not waiting:print('Waiting for shared ROM slot',name,flush=True);waiting=True
                time.sleep(1)
        try:
            print('Starting private ROM',name,flush=True);log=ROM/name/'launcher.log'
            with log.open('w') as stream:
                process=subprocess.Popen([sys.executable,str(R/'engquery_cpu_rom_v57x.py'),name],stdout=stream,stderr=subprocess.STDOUT,creationflags=0x08000000);bind(host.path,lease,process.pid);code=process.wait()
            assert code==0,(name,code);print('Completed ROM',name,flush=True)
            return dict(cpu=name,exit_code=code,log=str(log))
        finally:host.release(lease)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:rows=list(pool.map(one,PROFILES))
        (OUT/'CPU-dispatch.json').write_text(json.dumps(dict(status='PASS',rows=rows,shared_resource_leases=True),indent=2));collect()
    finally:host.close()

if __name__=='__main__':main()
