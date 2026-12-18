"""PIT measurements of source-bound conditional multi-output windows."""
import inspect,sys
import performance_v57 as p
import constant_costs_v56 as c
O=p.O/'extension'
def configure():
    def pairs():
        windows=p.read(O/'combined-synthesis/win2000-kernel32-8f36bcf59286.json')['windows'];rows=[]
        for w in windows:
            assert w['relation']['divisor']==[['#',10]] and w['RVA']==317730
            for a in w['alternatives']:
                assert a['proof']['accepted_as_equivalence']
                rows.append(dict(id=len(rows),family=w['project']+'@'+hex(w['RVA']),old=w['before'],new=a['hex'],proof=dict(a['proof'],proved=True),
                    source=w['source'],source_sha256=w['sha256'],source_rva=w['RVA'],original_bytes=len(bytes.fromhex(w['before'])),new_bytes=a['bytes'],
                    precondition='EBX=10*EAX+EDX mod2^32; original DIV succeeded',seed=dict(eax=0x12345678,edx=7,ebx=0xb60b60b7),source_entries_certified=False,production_promoted=False))
        control=p.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi').hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
        return rows
    c.OUT=O/'combined-costs';c.O=O;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=5000
    previous=c.configure
    def setup():
        rows=previous();transform=c.b.PROGRAM_TRANSFORM
        def seeded(program):
            program=transform(program);needle='mov eax,0x12345678;';assert program.count(needle)==16*len(rows)
            # Re-establish the proven relation EVERY iteration. Resetting EAX
            # alone is invalid after the preceding iteration overwrites EBX.
            return program.replace(needle,needle+'mov edx,7;mov ebx,0xb60b60b7;')
        c.b.PROGRAM_TRANSFORM=seeded;return rows
    c.configure=setup
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-v57x-combined-costs-')
        exec(compile(source,'v57x-combined-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    module=configure();action=sys.argv[1]
    if action=='summarize':module.pairs=lambda:p.read(module.OUT/'pairs.json')['pairs']
    if action=='build':module.build()
    elif action=='summarize':module.summarize()
    else:module.run(action)
