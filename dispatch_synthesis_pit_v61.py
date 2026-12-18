import argparse,concurrent.futures,json,subprocess,sys,time
from perf_storage_v59 import R
from boot_profiles_v58 import Host
OUT=R/'reports/performance-v61'
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--batch',type=int);args=parser.parse_args();batches=[args.batch] if args.batch is not None else range(4)
    rows=[]
    def measure(batch,cpu):
        host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096)
        try:
            path=OUT/('PIT-b'+str(batch)+'-'+cpu+'.log');assert not path.exists();lease=None;deadline=time.monotonic()+60
            while lease is None and time.monotonic()<deadline:
                lease=host.acquire(tokens=1,ram_mb=192)
                if lease is None:time.sleep(1)
            if lease is None:return dict(batch=batch,cpu=cpu,status='RESOURCE_WAIT')
            try:
                with path.open('x') as f:p=subprocess.run([sys.executable,str(R/'perf_synthesis_pit_v61.py'),cpu,'--batch',str(batch)],stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000,timeout=180)
                print(batch,cpu,p.returncode,flush=True);return dict(batch=batch,cpu=cpu,exit_code=p.returncode)
            finally:host.release(lease)
        finally:host.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        jobs=[pool.submit(measure,b,cpu) for b in batches for cpu in ['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']]
        target=OUT/('PIT-dispatch.json' if args.batch is None else 'PIT-dispatch-b'+str(args.batch)+'.json');assert not target.exists()
        for future in concurrent.futures.as_completed(jobs):rows.append(future.result());target.write_text(json.dumps(rows,indent=2))
if __name__=='__main__':main()
