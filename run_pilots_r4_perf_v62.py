"""Correct system-drive contract; no guessed DOS drive or new boot driver."""
import inspect
import run_pilots_r2_perf_v62 as prior
source=inspect.getsource(prior.main).replace('v62-pilots-r2','v62-pilots-r4').replace("OUT/'pilot-launcher'","OUT/'pilot-launcher-r4'").replace("OUT/'component-pilot-r2/component-pilot.exe'","OUT/'component-pilot-r4/component-pilot.exe'").replace("OUT/'kernel32-pilot/kernel32-pilot.exe'","OUT/'kernel32-pilot-r4/kernel32-pilot.exe'").replace(',1050,750)',',900,600)')
exec(compile(source,'v62-system-drive-qualified-pilots','exec'),prior.__dict__)
if __name__=='__main__':prior.main()
