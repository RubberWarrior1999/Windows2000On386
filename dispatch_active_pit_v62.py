"""Serial hidden ROM tests, cooperative resource budget, no Windows claims."""
import json,subprocess,sys,time
from perf_storage_v59 import R
from boot_profiles_v58 import Host
OUT=R/'reports/performance-v62'
def main():
    rows=[];host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);exact='--exact' in sys.argv;tag='PIT-exact' if exact else 'PIT';script='perf_exact_pit_v62.py' if exact else 'perf_active_pit_v62.py'
    try:
        for cpu in ['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']:
            lease=None;deadline=time.monotonic()+60
            while lease is None and time.monotonic()<deadline:
                lease=host.acquire(tokens=1,ram_mb=192)
                if lease is None:time.sleep(1)
            if lease is None:rows.append(dict(cpu=cpu,status='RESOURCE_WAIT'));continue
            try:
                with (OUT/(tag+'-'+cpu+'.log')).open('x') as f:r=subprocess.run([sys.executable,str(R/script),cpu],stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000,timeout=180)
                rows.append(dict(cpu=cpu,exit_code=r.returncode));(OUT/(tag+'-dispatch.json')).write_text(json.dumps(rows,indent=2));print(cpu,r.returncode,flush=True)
            finally:host.release(lease)
    finally:host.close()
if __name__=='__main__':main()
