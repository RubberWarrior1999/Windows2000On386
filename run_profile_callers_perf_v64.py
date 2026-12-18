"""Second fixed-RTC cold boot, with qualified caller counters."""
import inspect,json
from perf_storage_v59 import R,OUT as STORE
import run_profile_perf_v64 as previous
from observer_callers_reader_perf_v64 import Reader
OUT=R/'reports/performance-v64/profile-workload-r2';CASE=STORE/'windows/v64-profile-b2'

def main():
    from shutil import copyfile
    source=R/'reports/performance-v64/profile-workload'
    if OUT.exists():assert not CASE.exists(),'Never overwrite an existing guest run'
    else:OUT.mkdir()
    for name in ['profile.exe','build.json']:
        if (OUT/name).exists():assert (OUT/name).read_bytes()==(source/name).read_bytes()
        else:copyfile(source/name,OUT/name)
    code=inspect.getsource(previous.main).replace('performance-v64/observer-calibration','performance-v64/observer-calibration-r2')
    # The underlying source is v63; its runtime substitutions are extended here.
    needle="exec(compile(source,'v64-hidden-Windows-pilot','exec'),namespace);namespace['run']()"
    assert code.count(needle)==1
    code=code.replace(needle,"source=source.replace('v64-profile-b1','v64-profile-b2');"+needle)
    scope=dict(previous.__dict__,OUT=OUT,CASE=CASE,Reader=Reader);exec(compile(code,'v64-r2-source-bound-caller-pilot','exec'),scope);scope['main']()
if __name__=='__main__':main()
