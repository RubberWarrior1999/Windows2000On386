"""PIT of exact active-image register runs; source/Windows contracts separate."""
import inspect,json,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
import constant_costs_v56 as c
ROOT=R/'reports/performance-v62/PIT-active'
def pairs():
    audit=json.loads((ROOT.parent/'pilots/audit.json').read_text())['pilots'];n,k=audit;rows=[]
    for bit in [0,1]:
        prep=bytes.fromhex('6681f10080') if bit==0 else b''
        original=prep+bytes.fromhex(n['whole_prefix']+n['original'])
        for name,new in [('remove-NEG',prep+bytes.fromhex(n['whole_prefix'])),('same-size-LEA',prep+bytes.fromhex(n['whole_prefix']+n['equal_size_alternative']))]:
            rows.append(dict(family='NTDLL-'+name+'-bit'+str(bit),old=original.hex(),new=new.hex(),original_bytes=len(original),new_bytes=len(new),dead_EFLAGS_mask=0,contract='Prefix executed; all eight GPRs and six flags; no all-entry certificate'))
    rows.append(dict(family='ACTIVE-KERNEL32-modular',old=k['original'],new=k['alternative'],original_bytes=18,new_bytes=15,dead_EFLAGS_mask=0,contract='Full register run, all eight GPRs and six flags; not whole function'))
    for site in json.loads((ROOT.parent/'active-synthesis/hal.dll.json').read_text())['sites']:
        alt=site['unconditional'][0];rows.append(dict(family='ACTIVE-HAL-'+hex(site['RVA']),old=site['original'],new=alt['new'],original_bytes=len(bytes.fromhex(site['original'])),new_bytes=len(bytes.fromhex(alt['new'])),dead_EFLAGS_mask=0,contract='Complete register run ending at common CMP; all eight GPRs/six flags'))
    control='8bc203c22bc2';rows.append(dict(family='CLOCK_CONTROL',old=control,new=control,original_bytes=6,new_bytes=6,dead_EFLAGS_mask=0,contract='Paired identity control'))
    return [dict(r,id=i,production_promoted=False) for i,r in enumerate(rows)]
def configure():
    c.OUT=ROOT;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=1000
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','perf-v62-active-')
        exec(compile(source,'v62-active-PIT-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    m=configure();action=sys.argv[1]
    if action=='build':
        assert not ROOT.exists();m.build();(ROOT/'contract.json').write_text(json.dumps(dict(Ring=0,IF=0,fixed_seeds=True,full_helpers=False,Windows_performance=False,ROM_model_only=True,emulator_SHA256=sha(NT4/'emulator52/86Box.exe'),source_SHA256=sha(__file__)),indent=2))
    elif action=='summarize':m.summarize()
    else:m.run(action)
