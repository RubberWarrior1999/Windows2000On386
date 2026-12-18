"""Fresh Windows 2000 lab PIT measurements; never import another project's cost."""
import inspect,sys,json,hashlib
from active_helpers_v58 import R,O,read,save
import constant_costs_v56 as c
from ssa_helpers_v58 import proof
from portable_arithmetic_proofs_v56 import dependency

def make_pairs():
    z=dependency('z3');cs=dependency('capstone');rows=[];seen=set()
    source=O/'synthesis.json'
    windows=read(source)['windows'] if source.exists() else []
    # Permanent generator regression, with NO imported binary site or certificate.
    windows+=[dict(module='SSA_REGRESSION_FIXTURE',before='8bca8bd38bd98bc88bc6',alternatives=[dict(hex=x,bytes=len(bytes.fromhex(x))) for x in ['87d3918bc6','87d3918d06','87d38bc88bc6','87d38bc88d06','87d387c18bc6']])]
    for w in windows:
        for a in w['alternatives']:
            old=w['before'];new=a['hex'];key=(old,new)
            if key in seen:continue
            seen.add(key);contract=dict(project='windows2000',mode=32,before=old,after=new,source_sha256=w.get('source_sha256'),rva=w.get('rva'),all_GPRs_and_flags=True,
                exception_contract='No data accesses in window; entry/fetch/restart integration remains unproved',integration_certificate=None)
            p=proof(bytes.fromhex(old),bytes.fromhex(new),contract,z,cs);assert p['result']=='unsat'
            rows.append(dict(id=len(rows),family='W2K_'+old,old=old,new=new,proof=dict(p,proved=True),original_bytes=len(bytes.fromhex(old)),new_bytes=len(bytes.fromhex(new)),
                source=w.get('binary'),source_sha256=w.get('source_sha256'),source_rva=w.get('rva'),fixture=w['module']=='SSA_REGRESSION_FIXTURE',contract=contract))
    control='8bc283c00183e80133c233c23bce'
    rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
    save('measurement-input.json',dict(pairs=rows,measured=False,foreign_timings_imported=False));return rows

def configure():
    c.OUT=O/'costs';c.O=O;c.UNROLL=1;c.ITERATIONS=5000
    c.pairs=lambda:read(O/'measurement-input.json')['pairs']
    for name in ['run','summarize']:
        code=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-active-v58r1-costs-')
        exec(compile(code,'v58-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    action=sys.argv[1]
    if action=='prepare':make_pairs()
    else:
        module=configure()
        if action=='build':module.build()
        elif action=='summarize':module.summarize()
        else:module.run(action)
