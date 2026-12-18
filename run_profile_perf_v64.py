"""New private case and executable; previous v63 runtime and media stay sealed."""
import inspect,json
from perf_storage_v59 import R,OUT as STORE
import run_profile_perf_v63 as previous
from observer_reader_perf_v64 import Reader
OUT=R/'reports/performance-v64/profile-workload';CASE=STORE/'windows/v64-profile-b1'

def main():
    namespace=dict(previous.__dict__,OUT=OUT,CASE=CASE,Reader=Reader)
    source=inspect.getsource(previous.targets).replace("{x['id']} {x['bytes']}","{x['id']:x} {x['bytes']}")
    exec(compile(source,'v64-targets-hex-IDs','exec'),namespace)
    address=json.loads((OUT/'build.json').read_text())['phase_VA']
    source=inspect.getsource(previous.marker).replace('0x403000',hex(address));exec(compile(source,'v64-source-bound-phase-address','exec'),namespace)
    source=inspect.getsource(previous.run).replace('performance-v63/observer-calibration','performance-v64/observer-calibration').replace('v63-profile-b1','v64-profile-b1').replace('/B63PROF.TXT','/B64PROF.TXT').replace("='403000'","="+repr(format(address,'x')))
    anchor="before=binaries(vm/'disk.img');";assert source.count(anchor)==1
    replacement="config=vm/'86box.cfg';cfg=config.read_text();assert 'time_sync' not in cfg;assert cfg.count('[Machine]')==1;config.write_text(cfg.replace('[Machine]\\n','[Machine]\\ntime_sync = disabled\\n'));before=binaries(vm/'disk.img');"
    source=source.replace(anchor,replacement)
    exec(compile(source,'v64-hidden-Windows-pilot','exec'),namespace);namespace['run']()
if __name__=='__main__':main()
