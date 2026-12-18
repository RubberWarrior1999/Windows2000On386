"""New concrete execution, separately from SMT and PIT, all 89 real groups."""
from dxt_v65 import *
from components_v61 import run_window
def main():
    rows=[]
    for n,path in enumerate(sorted((V64/'server2003/groups').glob('*.json'))):
        group=read(path);old=group['original_hex'];best=min(group['candidates'],key=lambda c:(c['bytes'],c['hex']));cases=[]
        for seed in range(32):
            a=run_window(bytes.fromhex(old),seed,'resident');b=run_window(bytes.fromhex(best['hex']),seed,'resident');assert a==b and a['reached_end'] and not a['error'],(path.name,seed,a,b);cases.append(dict(seed=seed,passed=True))
        rows.append(dict(group=path.name,old=old,new=best['hex'],cases=cases));save('components/progress.json',dict(groups=n+1,cases=32*(n+1)))
    save('components/results.json',dict(rows=rows,groups=len(rows),comparisons=sum(len(r['cases']) for r in rows),passed=True,scope='Unicorn normal register-only concrete execution of freshly selected original/alternative bytes. Not Windows, fetch-fault closure, source reachability or physical CPU measurement',new_integration_certificates=0))
    print('Server component comparisons',sum(len(r['cases']) for r in rows),flush=True)
if __name__=='__main__':main()
