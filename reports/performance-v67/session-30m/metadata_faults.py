"""Synthetic demand/retry and write-protect faults. No OS page handler."""
from hot_diff import *
def run(q,mode,delta,match):
    cas=q['site_RVA']==0x64250
    ptr=0x80087000+delta;sp=0x90000
    outcomes=[]
    for k in ('old','new'):
        m,ev=machine(q,k)
        def w(where,value):m.mem_write(where,d(value))
        seed=[0xffffffff,0x12,ptr,7,0x12345,0x56789,0x123abc,sp,0x246]
        for reg,v in zip(regs,seed):m.reg_write(reg,v)
        mem=3 if match else 9
        for a,v in [(0xc0300000,0x85007),(0xc0000240,0x90007),(0xc0300800,0x85003),(0xc020021c,0x87003),(sp+4,3),(ptr,mem)]:w(a,v)
        if mode=='pde':m.mem_protect(0xc0300000,4096,u.UC_PROT_NONE)
        if mode=='pte':m.mem_protect(0xc0200000,4096,u.UC_PROT_NONE)
        if mode=='notpresent':m.mem_unmap(0x80087000,4096)
        if mode=='write':m.mem_protect(0x80087000,4096,u.UC_PROT_READ)
        if mode=='argument':m.mem_protect(sp,4096,u.UC_PROT_NONE)
        if mode=='frame':m.mem_protect(sp-4096,4096,u.UC_PROT_READ)
        where=q['helper_RVA'];end=q['return_RVA'];fault=None
        try:m.emu_start(where,end,count=500)
        except u.UcError as e:
            pc=m.reg_read(x.UC_X86_REG_EIP)
            i=next(md.disasm(bytes(m.mem_read(pc,15)),pc))
            fault=dict(error=e.errno,instruction=i.mnemonic+' '+i.op_str,relative_pc=pc-where,gpr=[m.reg_read(reg) for reg in regs])
            if mode in ('pde','pte'):
                assert e.errno==u.UC_ERR_READ_PROT
                m.mem_protect(0xc0300000 if mode=='pde' else 0xc0200000,4096,u.UC_PROT_ALL)
            elif mode=='notpresent':
                assert e.errno==u.UC_ERR_READ_UNMAPPED
                m.mem_map(0x80087000,4096);w(ptr,mem)
            elif mode=='write':
                assert e.errno==u.UC_ERR_WRITE_PROT
                m.mem_protect(0x80087000,4096,u.UC_PROT_ALL)
            elif mode=='argument':
                assert e.errno==u.UC_ERR_READ_PROT
                m.mem_protect(sp,4096,u.UC_PROT_ALL)
            elif mode=='frame':
                assert e.errno==u.UC_ERR_WRITE_PROT
                m.mem_protect(sp-4096,4096,u.UC_PROT_ALL)
            m.emu_start(pc,end,count=500)
        assert fault is not None and m.reg_read(x.UC_X86_REG_EIP)==end
        regsout=[m.reg_read(reg) for reg in regs]
        value=int.from_bytes(m.mem_read(ptr,4),'little')
        assert value==((7 if match else mem) if cas else mem-1) and regsout[0]==(mem if cas else mem-1)
        assert regsout[1:8]==seed[1:8]
        outcomes.append(dict(fault=fault,out=regsout,mem=value))
    a,b=outcomes
    assert a['out']==b['out'] and a['mem']==b['mem'] and a['fault']['error']==b['fault']['error']
    return dict(site=hex(q['site_RVA']),mode=mode,offset=delta,match=match,before_after=outcomes,same_fault_registers=a['fault']['gpr']==b['fault']['gpr'])
if __name__=='__main__':
    rows=[]
    for q in ld(D/'hot-pairs.json')['pairs']:
        for mode in ('pde','pte'):
            for delta in [0,4,0xffc]:
                for match in [False,True]:
                    rows.append(run(q,mode,delta,match))
    print(len(rows),sum(x['same_fault_registers'] for x in rows))
    with (D/'metadata-faults.json').open('x') as f:json.dump(rows,f,indent=2)
