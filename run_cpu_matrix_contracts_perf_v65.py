"""Serial, bounded private Windows trials; records failure without promotion."""
import json
import subprocess
import sys
import time
from perf_storage_v59 import R,sha

OUT=R/'reports/performance-v65/revision-r2'


def main():
    rows=[]
    for trial,profile in [(3,'dx2'),(4,'dx4'),(5,'am5x86-133'),(6,'am5x86-160')]:
        log=OUT/f'host-run-b{trial}.txt'
        assert not log.exists()
        began=time.time()
        with log.open('x') as stream:
            process=subprocess.run([sys.executable,str(R/'run_contracts_perf_v65_r2.py'),str(trial),profile],
                stdout=stream,stderr=subprocess.STDOUT,creationflags=0x08000000)
        result=OUT/f'windows/b{trial}/result.json'
        row=dict(trial=trial,profile=profile,returncode=process.returncode,
            host_elapsed=time.time()-began,host_log=str(log),host_log_SHA256=sha(log),
            classification=json.loads(result.read_text()).get('classification') if result.exists() else 'HARNESS_FAILURE',
            CPU_cost_qualified=False,production_promoted=False)
        rows.append(row);(OUT/'CPU-launches.json').write_text(json.dumps(rows,indent=2))
        print('V65_CPU_TRIAL',profile,row['classification'],row['returncode'],flush=True)
        # A shared platform or harness failure is not evidence about later CPUs.
        if process.returncode:
            break


if __name__=='__main__':main()
