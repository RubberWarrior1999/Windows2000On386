"""Differential x86 prefix tests. No interrupts or system calls are executed."""
from clock_common import *
import random, struct
def main():
    k,nt=qpc_images()
    u=dependency('unicorn')
    from unicorn import x86_const as X
    z,proofs,goal=proofset('prefix')
    base,stub,iat=0x7c594623,0x77f8896c,0x7c571364
    original=k.get_data(0x24623,18)
    ntbytes=nt.get_data(0x896c,14)
    assert original.hex()=='558bec51518d45f850ff7508ff156413577c'
    assert ntbytes.hex()=='b8900000008d542404cd2ec20800'
    code={kname:original[:5]+bytes.fromhex(mid)+original[9:] for kname,mid in [('baseline','8d45f850'),('mov','8bc450'),('push','54')]}
    # Test all plain GPR combinations with symbolic ESP. PUSH ESP uses pre-decrement ESP in 32-bit mode on 386.
    esp,eax,ebp,ecx,out=z.BitVecs('ESP0 EAX0 EBP0 ECX0 OutputPointer',32)
    mem=z.Array('Stack',z.BitVecSort(32),z.BitVecSort(32))
    loc=(esp-4)-8
    top=((esp-4)-4)-4
    guards=[z.UGE(esp,0x10020),z.ULE(esp,0x7ffefff0),esp&3==0]
    def after_call(src):
        m=mem
        for i,val in enumerate([ebp,ecx,ecx,src,out,base+18],1):m=z.Store(m,esp-i*4,val)
        return m
    goal('mov-at-call',guards,z.Or(loc!=top,after_call(loc)!=after_call(top)))
    goal('push-at-service',guards,z.Or(after_call(loc)!=after_call(top),loc!=top,
          z.BitVecVal(0x90,32)!=z.BitVecVal(0x90,32)))
    goal('push-eax-before-stub',guards,eax!=loc,'sat')
    goal('wrong-post-decrement',guards,after_call(loc)!=after_call(top-4),'sat')
    drift=z.BitVec('drift',32)
    goal('interior-entry',guards+[drift==4],loc!=top+drift,'sat')
    # Constrain the common suffix to sit at its original address. The variant begins
    # correspondingly later in separate private mappings. No in-place entry is asserted.
    regs=['EAX','EBX','ECX','EDX','ESI','EDI','EBP','ESP','EFLAGS','EIP']
    ids={r:getattr(X,'UC_X86_REG_'+r) for r in regs}
    def run(name,initial):
        data=code[name]
        start=base+len(original)-len(data)
        em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        for v in [base,iat,stub,0x30000]:em.mem_map(v&~4095,4096)
        em.mem_write(start,data);em.mem_write(stub,ntbytes)
        em.mem_write(iat,struct.pack('<I',stub))
        em.mem_write(initial['ESP'],struct.pack('<II',0x164000,0x38000))
        for reg,val in initial.items():em.reg_write(ids[reg],val)
        def snapshot():
            return {r:em.reg_read(rid)for r,rid in ids.items()}
        events=[];seen=[]
        def log(em,op,addr,size,value,user):
            val=value&((1<<(8*size))-1) if op==u.UC_MEM_WRITE else int.from_bytes(em.mem_read(addr,size),'little')
            events.append(('W' if op==u.UC_MEM_WRITE else 'R',addr,size,val))
        def trace(em,pc,size,user):seen.append(pc)
        em.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,log)
        em.hook_add(u.UC_HOOK_CODE,trace)
        try:
            em.emu_start(start,stub,count=20)
            pre=snapshot()
            assert pre['EIP']==stub
            em.emu_start(stub,stub+9,count=3)
            post=snapshot()
            assert post['EIP']==stub+9 and post['EAX']==0x90 and post['EDX']==initial['ESP']-20
            assert post['EFLAGS']==initial['EFLAGS']
            assert len(events)==8 and all(e[2]==4 for e in events)
            sp=initial['ESP']
            assert events==[('W',sp-4,4,initial['EBP']),('W',sp-8,4,initial['ECX']),('W',sp-12,4,initial['ECX']),
                ('W',sp-16,4,sp-12),('R',sp+4,4,0x38000),('W',sp-20,4,0x38000),
                ('R',iat,4,stub),('W',sp-24,4,base+18)]
            return dict(pre=pre,post=post,events=events,stack=bytes(em.mem_read(sp-24,32)).hex(),ins=len(seen))
        except u.UcError as exc:
            assert exc.errno==u.UC_ERR_WRITE_UNMAPPED
            snap=snapshot()
            return dict(error=exc.errno,registers=snap,hex_offset=hex(snap['EIP']-start),events=events)
    seed=0x6724623;rng=random.Random(seed);checks=[]
    for r in range(128):
        flags=0x202|sum(bit for idx,bit in enumerate([1,4,16,64,128,1024,2048]) if r&(1<<idx))
        case={reg:rng.getrandbits(32) for reg in regs[:7]}
        case.update(ESP=0x30000+rng.randrange(16,1000)*4,EFLAGS=flags)
        if r in (0,1,2,3):case['EAX']=[0,0xffffffff,case['ESP']-12,0x90][r]
        result={name:run(name,case)for name in code}
        baseline=result['baseline']
        assert result['mov']['pre']==baseline['pre']
        assert result['push']['pre']==dict(baseline['pre'],EAX=case['EAX'])
        for rec in result.values():
            for key in ['post','events','stack']:assert rec[key]==baseline[key]
        checks.append(dict(id=r,flags=flags,push_entry_eax_different=case['EAX']!=case['ESP']-12,
            digest=sha(json.dumps(result,sort_keys=True).encode())))
        if r==0:first=result
    faults=[]
    for gap in [0,4,8,12,16,20]:
        case.update(EAX=0xabababab,ESP=0x30000+gap)
        sample={name:run(name,case) for name in code}
        for name,rec in sample.items():
            assert rec['error']==u.UC_ERR_WRITE_UNMAPPED
            assert rec['events']==sample['baseline']['events']
            assert all(value==sample['baseline']['registers'][reg] for reg,value in rec['registers'].items() if reg not in ['EIP','EAX'])
        assert sample['mov']['registers']['EAX']==sample['baseline']['registers']['EAX']
        diff=sample['push']['registers']['EAX']!=sample['baseline']['registers']['EAX']
        assert diff==(gap>=12)
        faults.append(dict(gap=gap,push_fault_eax_differs=diff,examples=sample))
    result=dict(scope='Single-thread flat x86 in Unicorn. Synthetic IAT and committed private stack; starts vary to preserve call return. Stop before INT. No service, TF, MP, restart or kernel proof.',
        versions={'unicorn':u.__version__,'z3':z.get_version_string()},sources=SOURCES,
        offsets=dict(query=hex(base),iat=hex(iat),nt=hex(stub)),nt_stub=ntbytes.hex(),seed=seed,
        trials=len(checks),events_per_trial=8,pre_stub_eax_differences=sum(c['push_entry_eax_different']for c in checks),
        variants={name:dict(code=data.hex(),prefix_bytes=len(data),potential_bytes=len(original)-len(data),instructions_to_INT=first[name]['ins'])for name,data in code.items()},
        proofs=proofs,first=first,checks=checks,write_faults=faults,
        pe_certified_bytes=0,cycles_measured_here=None,integrated=False)
    print('QPC',len(checks),'fault cases',len(faults),save('candidate.json',result))
if __name__=='__main__':main()
