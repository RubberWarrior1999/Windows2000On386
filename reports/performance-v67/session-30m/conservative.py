"""Follow-up: preserve EAX at the XADD helper's simulated PDE read."""
from metadata_faults import run
from hot_diff import *
from liveness import audit
import inspect
bad=ld(D/'metadata-faults.json')
dif=[x for x in bad if not x['same_fault_registers']]
assert len(dif)==6 and all(x['site']=='0x4e8e9' and x['mode']=='pde' for x in dif)
for x in dif:
    a,b=x['before_after'];assert a['fault']['gpr'][1:]==b['fault']['gpr'][1:]
source=inspect.getsource(compile_pair)
needle="            rewrites.append"
assert source.count(needle)==1
source=source.replace(needle,"            assert src.hex()=='bf000000008b451801c7'\n            dst=bytes.fromhex('8b451889c7')\n"+needle).replace('7 if rva==','5 if rva==')
env=dict(globals());exec(compile(source,'conservative-temporary-IR','exec'),env)
q=env['compile_pair'](0x4e8e9);p=ld(D/'hot-pairs.json')['pairs'][0];q['entry']=p['entry']
assert p['old']==q['old']
liveness=audit(q,'new');diff=test(q)
faults=[run(q,mode,delta,match) for mode in ('frame','notpresent','write','pde','pte') for delta in (0,4,4092) for match in (False,True)]
print(diff,len(faults),sum(x['same_fault_registers'] for x in faults))
with (D/'conservative.json').open('x') as f:json.dump(dict(q=q,diff=diff,faults=faults,liveness=liveness,measured=False),f,indent=2)
assert all(x['same_fault_registers'] for x in faults)
