"""Serial CPU-model runs; failed/partial ROM receipts are never admitted."""
import json,subprocess,sys
from perf_storage_v59 import R
OUT=R/'reports/performance-v64/full-native-PIT-r3'

def main():
    names=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
    for name in names:
        result=R/'reports'/('perf-v64-full-helpers-r3-'+name)/'result.json'
        if result.exists():
            prior=json.loads(result.read_text());assert prior.get('benchmark_marker')=='0x24b0d00d';continue
        log=OUT/('run-'+name+'.log')
        with log.open('x') as output:p=subprocess.run([sys.executable,str(R/'full_native_pit_perf_v64.py'),name],stdout=output,stderr=subprocess.STDOUT,creationflags=0x08000000)
        assert p.returncode==0,(name,p.returncode,str(log));data=json.loads(result.read_text());assert data['benchmark_marker']=='0x24b0d00d' and data['completed_records']==192
        print('PIT_MODEL_COMPLETE',name,192,flush=True)
if __name__=='__main__':main()
