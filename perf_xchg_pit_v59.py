"""Private paired PIT: 4/5/6-byte XCHG forms and complete small contexts.

Core-only pairs use explicit equal-operand/equal-flag seeds. Contextual pairs
include their common kill. They do not certify site preconditions or atomicity.
"""
import inspect,json,sys
from perf_storage_v59 import R,OUT,sha
import constant_costs_v56 as c
from recover_windows_v57x import NT4
ROOT=OUT/'atomic-PIT'

def pairs():
    six='89d0870139c0';four='89d08701';five='92870139c0'
    cases=[('core-four',six,four,'entry EAX=EDX and arithmetic flags=0x44'),('core-five',six,five,'entry EAX=EDX and arithmetic flags=0x44'),('core-six-control',six,six,'paired identity control'),('four-following-CMP',six+'39f3',four+'39f3','following CMP kills all arithmetic flags'),('five-following-EDX',six+'89f2',five+'89f2','following MOV EDX,ESI kills EDX; no intervening observer'),('CLI-MOV-under-IF0','9cfa8b0189119d39c0',six,'normal resident memory, IF0, no concurrent observer; memory atomicity is a separate contract'),('CLOCK_CONTROL','89d001d029d0','89d001d029d0','clock identity control')]
    return [dict(id=i,family=n,old=a,new=b,original_bytes=len(bytes.fromhex(a)),new_bytes=len(bytes.fromhex(b)),contract=contract,production_promoted=False) for i,(n,a,b,contract) in enumerate(cases)]

def configure():
    c.OUT=ROOT;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=2000;previous=c.configure
    def setup():
        rows=previous();transform=c.b.PROGRAM_TRANSFORM
        def seeded(program):
            program=transform(program);needle='mov eax,0x12345678;';assert program.count(needle)==16*len(rows)
            return program.replace(needle,'mov eax,20;mov edx,20;mov ecx,0x87000;mov dword ptr [ecx],7;cmp edi,edi;')
        c.b.PROGRAM_TRANSFORM=seeded;return rows
    c.configure=setup
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','perf-v59-XCHG-PIT-');exec(compile(source,'v59-XCHG-PIT-'+name,'exec'),c.__dict__)
    return c

def main():
    m=configure();action=sys.argv[1]
    if action=='build':
        assert not ROOT.exists();m.build();(ROOT/'contract.json').write_text(json.dumps(dict(exact_86Box_SHA256=sha(NT4/'emulator52/86Box.exe'),common_per_iteration_seed='EAX=EDX=20, ECX=0x87000, [ECX]=7, arithmetic flags=0x44',IF=0,ordinary_low_RAM=True,absolute_iteration_cost_includes_common_setup_and_snapshot=True,paired_deltas_are_primary=True,full_helpers_measured=False,Windows_speedup_measured=False),indent=2))
    elif action=='summarize':
        m.summarize();p=ROOT/'results.json';r=json.loads(p.read_text());r['scope_correction']='Data-memory XCHG slices, exact seeded contracts and common following kills. Raw block cycles include common per-iteration setup/capture; use paired deltas. Neither full guarded helper cost nor Windows speedup.';r['fault_and_atomicity_contracts_certified']=False;p.write_text(json.dumps(r,indent=2))
    else:m.run(action)

if __name__=='__main__':main()
