"""Source-specific whole-window PIT timings, including the real temporary kill."""
import inspect,sys
import performance_v57 as p
import constant_costs_v56 as c
O=p.O/'extension'
def configure(bank='original'):
    def pairs():
        rows=[]
        for window in p.read(O/'real-permutation-synthesis.json')['windows']:
            for size in ([6] if bank=='direct' else [5,6]):
                candidate=next(row for row in window['alternatives'] if row['bytes']==size and ((row.get('family')=='permutation-with-real-suffix')==(bank=='direct')));proof=dict(candidate['proof'],proved=candidate['proof']['result']=='unsat')
                rows.append(dict(id=len(rows),family=window['project']+'@'+hex(window['rva']),old=window['before'],new=candidate['hex'],proof=proof,
                    source=window['binary'],source_sha256=window['source_sha256'],source_rva=window['rva'],original_bytes=window['bytes'],new_bytes=size,
                    construction='AUTOMATIC_MULTI_OUTPUT_MOV_XCHG_LEA_WITH_REAL_TEMP_KILL',source_memory_events=0,source_entries_certified=False,production_promoted=False))
        control=p.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi').hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
        return rows
    c.OUT=O/('real-permutation-direct-costs' if bank=='direct' else 'real-permutation-costs');c.O=O;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=5000
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-v57x-'+('direct' if bank=='direct' else 'real')+'-permutations-')
        exec(compile(source,'v57x-real-permutation-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    module=configure(sys.argv[2] if len(sys.argv)>2 else 'original');action=sys.argv[1]
    if action=='summarize' and (module.OUT/'pairs.json').exists():module.pairs=lambda:p.read(module.OUT/'pairs.json')['pairs']
    if action=='build':module.build()
    elif action=='summarize':module.summarize()
    else:module.run(action)
