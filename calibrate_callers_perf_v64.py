import inspect,sys
from perf_storage_v59 import R
import calibrate_observer_perf_v64 as previous
from observer_callers_reader_perf_v64 import Reader
OUT=R/'reports/performance-v64/observer-calibration-r2'

def main():
    name='build' if sys.argv[1]=='build' else 'run';source=inspect.getsource(getattr(previous,name))
    if name=='build':source=source.replace('reports/performance-v64/profiler','reports/performance-v64/profiler-r2')
    scope=dict(previous.__dict__,OUT=OUT,Reader=Reader);exec(compile(source,'v64-r2-private-calibration','exec'),scope);scope[name]()
if __name__=='__main__':main()
