"""Batch runner for all selected additional complete constant-fold programs."""
import inspect,json,sys
import constant_costs_v56 as c

def configure_batch(batch):
    report=json.loads((c.O/'extra-benchmark-forms.json').read_text());forms=report['forms'][batch*8:(batch+1)*8];assert forms
    def pairs():
        rows=[dict(row,id=n) for n,row in enumerate(forms)]
        control=c.f.d.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',0).hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
        return rows
    c.OUT=c.O/('extra-costs-'+str(batch).zfill(2));c.pairs=pairs
    for name in ['run','summarize']:
        text=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-constant-v56-extra'+str(batch).zfill(2)+'-')
        text=text.replace("family.startswith('constant-MUL')","family.startswith(('constant-MUL','automatic-constant'))")
        exec(compile(text,'v56-extra-'+name,'exec'),c.__dict__)
    return c

if __name__=='__main__':
    batch=int(sys.argv[1]);action=sys.argv[2];module=configure_batch(batch)
    if action=='build':module.build()
    elif action=='summarize':module.summarize()
    else:module.run(action)
