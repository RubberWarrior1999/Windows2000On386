"""Run source-bound private ROMs, one emulator at a time, with host leases."""
import argparse,subprocess,sys,time
from active_helpers_v58 import R,read,sha
from contracts_v61 import OUT,put
from diagnostic_costs_v57 import profiles
from boot_profiles_v58 import Host

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--only-relay',action='store_true');parser.add_argument('--only-near',action='store_true');parser.add_argument('--batch',default='r1');args=parser.parse_args()
    folder=OUT/('DXTMSFT/benchmark-runs-v62'+('' if args.batch=='r1' else '-'+args.batch));folder.mkdir(exist_ok=True)
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);results=[]
    try:
        for script in (['near_atomic_permutation_costs_v62.py'] if args.only_near else ['dxt_relay_faults_v62.py'] if args.only_relay else ['dxt_relay_faults_v62.py','joint_permutation_costs_v62.py']):
            for cpu in profiles():
                name=cpu['name'];lease=None;deadline=time.monotonic()+180
                while lease is None and time.monotonic()<deadline:
                    lease=host.acquire(tokens=1,ram_mb=384)
                    if lease is None:time.sleep(1)
                if lease is None:raise RuntimeError('HOST_RESOURCE_WAIT')
                logfile=folder/(Path(script).stem+'-'+name+'.log');started=time.monotonic()
                try:
                    print('Starting',script,name,flush=True)
                    with logfile.open('w') as f:q=subprocess.run([sys.executable,str(R/script),'run','--cpu',name],cwd=R,stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000,timeout=300)
                    results.append(dict(script=script,CPU=name,returncode=q.returncode,elapsed=time.monotonic()-started,log=str(logfile),log_sha256=sha(logfile.read_bytes())))
                    put(str(folder.relative_to(OUT)/'status.json'),dict(rows=results))
                    print('Finished',script,name,q.returncode,flush=True)
                finally:host.release(lease)
            q=subprocess.run([sys.executable,str(R/script),'analyze'],cwd=R,creationflags=0x08000000)
            if q.returncode:raise RuntimeError('Analysis failed: '+script)
    finally:host.close()

if __name__=='__main__':
    from pathlib import Path
    main()
