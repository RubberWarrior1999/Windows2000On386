import inspect,json
from perf_storage_v59 import R,sha
import build_observer_perf_v64 as previous
from observer_callers_perf_v64 import patch
OUT=R/'reports/performance-v64/profiler-r2'

def main():
    scope=dict(previous.__dict__,OUT=OUT,patch=patch)
    source=inspect.getsource(previous.main).replace("'observer_extension_perf_v64.py'","'observer_callers_perf_v64.py'")
    exec(compile(source,'v64-caller-counter-build','exec'),scope);scope['main']()
    p=OUT/'contract.json';record=json.loads(p.read_text());record.update(revision=2,caller_capture_before_exception_entry=True,caller_row_bytes=80,caller_capacity=4096,process_and_thread_generation_certification=False)
    p.write_text(json.dumps(record,indent=2));print('CALLER_OBSERVER_BUILT',record['exe_SHA256'])
if __name__=='__main__':main()
