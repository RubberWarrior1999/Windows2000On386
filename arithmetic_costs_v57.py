"""Measure the exact equal-size integrations with their real data contexts."""
import inspect,sys
import performance_v57 as p
import constant_costs_v56 as c
def configure():
    def pairs():
        rows=[]
        for candidate in p.read(p.O/'remainder-chain-proofs.json')['candidates']:
            divisor=10 if candidate['name'].endswith('10') else 100
            prefix=p.asm('mov ebx,eax;xor edx,edx;mov ecx,'+str(divisor)+';div ecx'+(';mov ecx,0x5d9' if divisor==10 else ''))
            old=prefix+bytes.fromhex(candidate['old']);new=prefix+bytes.fromhex(candidate['new'])
            rows.append(dict(id=len(rows),family=candidate['name'],old=old.hex(),new=new.hex(),proof=candidate['proof'],
                original_bytes=len(old),new_bytes=len(new),source_window_bytes=candidate['bytes'],
                construction='EXACT_DIV_REMAINDER_SAME_SIZE',includes_division=True,production_promoted=False))
        kernel=p.read(p.O/'arithmetic-components.json')['kernels'][0]
        enter=p.asm('push ebp;mov ebp,0x88000');leave=p.asm('pop ebp')
        old=enter+bytes.fromhex(kernel['old'])+leave;new=enter+bytes.fromhex(kernel['new'])+leave
        rows.append(dict(id=len(rows),family='kernel-twice28-shared-equal-size',old=old.hex(),new=new.hex(),proof=kernel['proof'],
            original_bytes=len(old),new_bytes=len(new),source_window_bytes=17,common_frame_fixture_bytes=len(enter)+len(leave),
            construction='EXACT_KERNEL_WINDOW_WITH_SPILL_AND_SHORT_XCHG',includes_original_spill=True,production_promoted=False))
        control=p.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',0).hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
        return rows
    c.O=p.O;c.OUT=p.O/'arithmetic-costs';c.pairs=pairs
    for name in ['run','summarize']:
        text=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-performance-v57-arithmetic-')
        exec(compile(text,'v57-arithmetic-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    action=sys.argv[1];module=configure()
    if action=='build':module.build()
    elif action=='summarize':module.summarize()
    else:module.run(action)
