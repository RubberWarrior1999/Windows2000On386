"""Exercise each actual imported operation's startup guard, not just INC."""
import json
from pathlib import Path
import direct_386_backend as d
from test_interlocked_v34 import selector
from test_user_atomics_v35 import bases
from build_user_atomics_v35 import FUNCTIONS,KERNEL32_BASE
R=d.R;O=R/'installer-v35'

def main():
    m=json.loads((O/'user-atomics.json').read_text());cases=0;rows=[]
    for n,row in enumerate(m['modules']):
        operations=sorted({x['operation'] for x in row['helpers']})
        for op in operations:
            f=FUNCTIONS[op];ptr=KERNEL32_BASE+f['rva']
            for base in bases(row):
                selector(row,base,corrupt='implementation',implementation_pointer=ptr,implementation_lock_offset=f['lock_offset']);cases+=1
                selector(row,base,loader_prefix=True,implementation_pointer=ptr,implementation_lock_offset=f['lock_offset']);cases+=1
        rows.append(dict(module=row['module'],sha256=row['sha256'],operations=operations,passed=True))
        if n%40==0:print('Targeted startup guards',n+1,'images',cases,'cases PASS',flush=True)
    (R/'reports/iteration35-startup-guard-tests.json').write_text(json.dumps(dict(status='PASS',cases=cases,modules=rows,scope='Every imported INC/DEC/ExchangeAdd implementation and UP-prefix variant checked independently, at preferred/relocated bases'),indent=2)+'\n')
    print(cases,'targeted startup guards PASS',flush=True)
if __name__=='__main__':main()
