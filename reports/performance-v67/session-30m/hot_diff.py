"""Execute the actual helper pairs, recording external DWORD events and restoration."""
from hot import *
u=dependency('unicorn');x=importlib.import_module('unicorn.x86_const')
regs=[getattr(x,'UC_X86_REG_'+n) for n in 'EAX EBX ECX EDX ESI EDI EBP ESP EFLAGS'.split()]
def d(v):return struct.pack('<I',v&0xffffffff)
def machine(q,k):
    m=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    for addr,n in [(0,0x400000),(0x80087000,0x2000),(0xc0000000,4096),(0xc0200000,4096),(0xc0300000,4096)]:m.mem_map(addr,n)
    m.mem_write(q['helper_RVA'],bytes.fromhex(q[k]))
    events=[]
    def mark(m,kind,where,size,value,_):
        events.append([kind,where,size,value if kind==u.UC_MEM_WRITE else 0])
    m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mark)
    m.hook_add(u.UC_HOOK_CODE,lambda m,a,n,p:m.emu_stop(),None,q['site_RVA'],q['site_RVA'])
    return m,events
def apply(q,model,seed,mem,cmp,pte,stackpte):
    m,events=model;events.clear();s=q['site_RVA'];ptr=seed[2]
    for reg,value in zip(regs,seed):m.reg_write(reg,value)
    m.mem_write(s,bytes.fromhex(q['entry']))
    for where,v in [(0xc0300000,0x85007),(0xc0000240,stackpte),(0xc0300800,0x85003),(0xc020021c,pte),(0x90004,cmp),(ptr,mem)]:m.mem_write(where,d(v))
    m.emu_start(q['helper_RVA'],q['return_RVA'],count=500)
    end=m.reg_read(x.UC_X86_REG_EIP)
    assert end in (s,q['return_RVA']),hex(end)
    out=[m.reg_read(a) for a in regs]
    frame=bytes(m.mem_read(0x8ff60,0xa0))
    return end,out,bytes(m.mem_read(s,len(bytes.fromhex(q['entry'])))),list(events),frame
def test(q):
    rng=random.Random(q['site_RVA']);models=[machine(q,k) for k in ('old','new')]
    cas=q['site_RVA']==0x64250;counts={};digest=hashlib.sha256()
    for t in range(1024):
        def val():return rng.getrandbits(32)
        a,b,c,cmp=val(),val(),val(),val()
        if t<128:
            v=[0,1,0xffffffff,0x80000000,0x7fffffff,0x55555555,0xaaaaaaaa,0xf]
            a=v[t%8];b=v[(t//8)%8];c=v[(t//3)%8]
        if t%2==0:cmp=c
        ptr=0x80087000+4*(t%1024)
        pt=0x87003 if t<768 else [0,0x87001,0x87203,0x87403,0x87013,0xa0003,0x2000003][t%7]
        spt=0 if cas and t>=960 else 0x90007
        seed=[a,val(),ptr,b,val(),val(),val(),0x90000,2|(val()&0xed5)]
        l,r=[apply(q,m,seed,c,cmp,pt,spt) for m in models]
        assert l==r,(t,l[:3],r[:3])
        end,out,code,events,frame=l
        data=[ev for ev in events if ev[1]==ptr]
        expect=seed.copy()
        if t>=768:
            label='restore'
            assert end==q['site_RVA'] and code.hex()==q['original'] and out==seed and not data
        else:
            assert end==q['return_RVA']
            if cas:
                label='equal' if cmp==c else 'unequal';expect[0]=c
                write=b if cmp==c else c
                res=(cmp-c)&0xffffffff
                flags=(cmp<c)|(((res&255).bit_count()%2==0)<<2)|((cmp^c^res)&16)|((res==0)<<6)|((res>>24)&128)|((((cmp^c)&(cmp^res))>>20)&0x800)
                mask=0x8d5
            else:
                label='xadd';expect[0]=res=(c-1)&0xffffffff;write=(c+a)&0xffffffff
                flags=(((res&255).bit_count()%2==0)<<2)|((res==0)<<6)|((res>>24)&128)
                mask=0x8c5
            assert out[:-1]==expect[:-1] and ((out[-1]^seed[-1])&~0x8d5)==0 and ((out[-1]^flags)&mask)==0
            assert data==[[u.UC_MEM_READ,ptr,4,0],[u.UC_MEM_WRITE,ptr,4,write]]
        counts[label]=counts.get(label,0)+1;digest.update(repr(l).encode())
    return dict(site=hex(q['site_RVA']),counts=counts,trace_hash=digest.hexdigest(),scope='Synthetic paging metadata in Unicorn. Full memory hook trace including private frame. No asynchronous events or TF. Stop prior to restored original. CAS failed writeback counted, TEST AF undefined.')
if __name__=='__main__':
    data=[]
    for q in ld(D/'hot-pairs.json')['pairs']:
        item=test(q);print(item);data.append(item)
    with (D/'hot-differential.json').open('x') as f:json.dump(data,f,indent=2)
