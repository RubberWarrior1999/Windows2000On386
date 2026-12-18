"""Verify resident v18 shim, timer hook and trampoline, then inspect liveness."""
from pathlib import Path
import sys
R=Path(__file__).resolve().parent
source=(R/'check_lsass_runtime_v16.py').read_text().replace('installer-v16','installer-v18').replace('v16','v18')
needle="report={'capture':label"
assert source.count(needle)==1
checks="""patch=m['boot_animation_patch']
assert read(0x80400000+patch['call_rva'],5)==bytes.fromhex(patch['patched_call'])
assert read(0x80400000+patch['thunk_rva'],13)==bytes.fromhex(patch['thunk_bytes'])
"""
source=source.replace(needle,checks+needle)
source=source.replace("report['lsass_alive']=", "report['animation_patch_resident_verified']=True\nreport['animation_period_requested_ms']=200\nreport['animation_timer_live_period_ms']=u(0x80476064)\nreport['current_irql']=read(0xffdff024,1)[0]\nreport['dpc_active']=u(0xffdff7e0)\nreport['lsass_alive']=")
exec(compile(source,str(R/'check_lsass_runtime_v16.py'),'exec'))
