"""One bounded ROM worker; shares admission with ongoing Windows validation."""
import json,subprocess,sys,time
from perf_storage_v59 import R,OUT
from boot_profiles_v58 import Host
PROFILES=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
def main():
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);rows=[]
    try:
        for kind in ['pit','faults']:
            for profile in PROFILES:
                script=R/('perf_xchg_'+kind+'_v59.py');log=OUT/('ROM-'+kind+'-'+profile+'.log');assert not log.exists();lease=None;until=time.monotonic()+180
                while lease is None and time.monotonic()<until:
                    lease=host.acquire(tokens=1,ram_mb=192)
                    if lease is None:time.sleep(1)
                if lease is None:rows.append(dict(kind=kind,cpu=profile,status='RESOURCE_WAIT'));continue
                try:
                    print('PRIVATE ROM',kind,profile,flush=True)
                    with log.open('w') as f:p=subprocess.run([sys.executable,str(script),profile],stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000,timeout=150)
                    rows.append(dict(kind=kind,cpu=profile,exit_code=p.returncode,log=str(log)));assert p.returncode==0,(kind,profile)
                finally:host.release(lease)
    finally:host.close();(OUT/'ROM-dispatch.json').write_text(json.dumps(rows,indent=2))
if __name__=='__main__':main()
