"""KERNEL32 first, line-level durable logs, bounded completion-aware capture."""
import inspect
import runtime_harness_v58
from runtime_pilots_perf_v62 import run
import run_pilots_r2_perf_v62 as prior
runtime_harness_v58.run=run
source=inspect.getsource(prior.main).replace('v62-pilots-r2','v62-pilots-r5').replace("OUT/'pilot-launcher'","OUT/'pilot-launcher-r5'").replace("OUT/'component-pilot-r2/component-pilot.exe'","OUT/'component-pilot-r5/component-pilot.exe'").replace("OUT/'kernel32-pilot/kernel32-pilot.exe'","OUT/'kernel32-pilot-r5/kernel32-pilot.exe'").replace(',1050,750)',',1800,1500)')
exec(compile(source,'v62-pilots-line-level-logging','exec'),prior.__dict__)
if __name__=='__main__':prior.main()
