"""Versioned copy of the component runner; inherited references stay read-only."""
import inspect
import run_component_pilot_perf_v62 as prior
source=inspect.getsource(prior.main).replace('v62-component-pilot','v62-kernel32-pilot').replace("'component-pilot/component-pilot.exe'","'kernel32-pilot/kernel32-pilot.exe'").replace("['/B62SD.TXT']","['/B62KR.TXT','/B62KRCH.TXT']").replace(',1200,900)',',900,600)')
needle="before=binaries(vm/'disk.img');"
assert source.count(needle)==1
source=source.replace(needle,needle+"assert before['/WINNT.1/SYSTEM32/KERNEL32.DLL']=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6';")
exec(compile(source,'v62-kernel32-private-runner','exec'),prior.__dict__)
if __name__=='__main__':prior.main()
