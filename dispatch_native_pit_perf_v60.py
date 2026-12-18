"""Measure remaining profiles with cooperative admission and private ROMs."""
import json,subprocess,sys,time
from perf_storage_v59 import R
from boot_profiles_v58 import Host
OUT=R/'reports/performance-v60'
def main():
    host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);rows=[]
    try:
        for profile in ['intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']:
            log=OUT/('native-ROM-'+profile+'.log');assert not log.exists();lease=None;deadline=time.monotonic()+60
            while lease is None and time.monotonic()<deadline:
                lease=host.acquire(tokens=1,ram_mb=192)
                if lease is None:time.sleep(1)
            if lease is None:rows.append(dict(profile=profile,status='HOST_RESOURCE_WAIT'));continue
            try:
                with log.open('x') as f:p=subprocess.run([sys.executable,str(R/'perf_native_ring0_pit_v60.py'),profile],stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000,timeout=180)
                rows.append(dict(profile=profile,returncode=p.returncode,log=str(log)));print(profile,p.returncode,flush=True)
            finally:host.release(lease)
    finally:host.close();(OUT/'native-ROM-dispatch.json').write_text(json.dumps(rows,indent=2))
if __name__=='__main__':main()
