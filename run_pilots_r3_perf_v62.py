"""Loader control: initialized-data probes plus unchanged no-data child."""
import inspect
import run_pilots_r2_perf_v62 as prior
source=inspect.getsource(prior.main).replace('v62-pilots-r2','v62-pilots-r3').replace("OUT/'pilot-launcher'","OUT/'pilot-launcher-r3'").replace("OUT/'component-pilot-r2/component-pilot.exe'","OUT/'component-pilot-r3/component-pilot.exe'").replace("OUT/'kernel32-pilot/kernel32-pilot.exe'","OUT/'kernel32-pilot-r3/kernel32-pilot.exe'")
needle="logs=['/B62WR.TXT'";assert source.count(needle)==1
source=source.replace(needle,"changes.append(rec.install(vm/'disk.img','/B62ND.EXE',(OUT/'component-pilot-r2/component-pilot.exe').read_bytes()))\n    "+needle)
exec(compile(source,'v62-loader-data-control','exec'),prior.__dict__)
if __name__=='__main__':prior.main()
