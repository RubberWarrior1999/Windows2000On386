"""Ring0 resident-memory slices only; excludes #UD/RAS/scheduler overhead."""
import inspect,json,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
import constant_costs_v56 as c
ROOT=R/'reports/performance-v60/native-PIT'
def pairs():
    rows=[('exchange-context','9cfa8b0189119d39c0','89d0870139c0','IF0, ordinary resident RAM; atomic/fault equivalence open'),('four-byte-context','89d0870139c039f3','89d0870139f3','Following CMP EBX,ESI kills all arithmetic flags'),('add-vs-inc-CF-dead','f00111','f0ff01','EDX=1; CF dead, old-memory result dead'),('sub-vs-dec-CF-dead','f02911','f0ff09','EDX=1; CF dead, old-memory result dead'),('bit-set-flags-dead','f0830902','f00fba2901','LOCK OR [ECX],2 vs LOCK BTS [ECX],1; all flags dead'),('identity-clock','89d001d029d0','89d001d029d0','Paired identical code')]
    return [dict(id=i,family=n,old=a,new=b,original_bytes=len(bytes.fromhex(a)),new_bytes=len(bytes.fromhex(b)),contract=contract,production_promoted=False) for i,(n,a,b,contract) in enumerate(rows)]
def configure():
    c.OUT=ROOT;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=2000;previous=c.configure
    def setup():
        rows=previous();transform=c.b.PROGRAM_TRANSFORM
        def seed(program):
            program=transform(program);needle='mov eax,0x12345678;';assert program.count(needle)==16*len(rows)
            return program.replace(needle,'mov eax,1;mov edx,1;mov ecx,0x87000;mov dword ptr [ecx],7;cmp edi,edi;')
        c.b.PROGRAM_TRANSFORM=seed;return rows
    c.configure=setup
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','perf-v60-native-ring0-')
        if name=='summarize':
            source=source.replace("'CLOCK_CONTROL'","'identity-clock'")
            needle="            assert len({json.dumps(r['full_endpoint'],sort_keys=True) for r in records})==1,(profile['name'],form['family'],'All-register/flag endpoint discrepancy')"
            replacement="""            ignored=0x8d5 if form['family']=='bit-set-flags-dead' else 1 if form['family'] in ['add-vs-inc-CF-dead','sub-vs-dec-CF-dead'] else 0
            endpoints=[]
            for r in records:
                e=dict(r['full_endpoint']);e['EFLAGS']=hex(int(e['EFLAGS'],16)&~ignored);endpoints.append(json.dumps(e,sort_keys=True))
            assert len(set(endpoints))==1,(profile['name'],form['family'],'Contract endpoint discrepancy')"""
            assert needle in source;source=source.replace(needle,replacement)
        exec(compile(source,'v60-native-'+name,'exec'),c.__dict__)
    return c
def main():
    m=configure();action=sys.argv[1]
    if action=='build':
        assert not ROOT.exists();m.build();(ROOT/'contract.json').write_text(json.dumps(dict(Ring=0,IF=0,seed='EAX=EDX=1 ECX=87000h memory=7',full_helpers=False,UD_handler_measured=False,RAS_measured=False,scheduler_cost=False,Windows_speedup=False,emulator_SHA256=sha(NT4/'emulator52/86Box.exe')),indent=2))
    elif action=='summarize':
        m.summarize();p=ROOT/'results.json';r=json.loads(p.read_text());r['CPL']=0;r['full_helpers_measured']=False;r['UD_handler_measured']=False;r['RAS_measured']=False;r['scheduler_overhead_measured']=False
        for row in r['results']:row['dead_EFLAGS_mask']=0x8d5 if row['family']=='bit-set-flags-dead' else 1 if row['family'] in ['add-vs-inc-CF-dead','sub-vs-dec-CF-dead'] else 0
        p.write_text(json.dumps(r,indent=2))
    else:m.run(action)
if __name__=='__main__':main()
