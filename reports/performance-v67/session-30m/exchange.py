"""Isolated NT5 already-selected exchange, no PE or guest image writes."""
import sys,json,hashlib,struct,gzip,importlib,random
from pathlib import Path
D=Path(__file__).resolve().parent;R=D.parents[2];sys.path.insert(0,str(R))
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_objects_v59 import Memory
def sha(x):return hashlib.sha256(x).hexdigest()
def ld(p):return json.loads(p.read_text())
M=R/'installer-v41/ntoskrnl.exe.manifest.json'
site=0xaab4b
p=next(x for x in ld(M)['direct_privileged_backend']['selected'] if x['rva']==site)
old=bytes.fromhex(p['thunk_bytes']);helper=p['thunk_rva']
cs=dependency('capstone');md=cs.Cs(3,4);md.detail=True
def instructions(b):return list(md.disasm(b,helper))
def generate():
    ks=dependency('keystone');a=ks.Ks(ks.KS_ARCH_X86,ks.KS_MODE_32)
    loc={};parts=[];at=helper
    for i in instructions(old):
        loc[i.address]=at;b=bytes(i.bytes)
        if i.address in [0x3473fe,0x3474cd]:b=b''
        elif 0x347401<=i.address<=0x3474d0:
            op=i.op_str.replace('edi','ecx').replace('edx','esi')
            if i.address==0x3474d0:op='dword ptr [ecx], edx'
            if op!=i.op_str:
                b=bytes(a.asm(i.mnemonic+' '+op,at)[0]);assert len(b)==i.size
        elif i.address==0x3474d2:b=bytes.fromhex('89551c')
        parts.append((at,i,b));at+=len(b)
    res=b''
    for at,i,b in parts:
        if i.mnemonic.startswith('j'):
            dest=i.operands[0].imm;off=loc.get(dest,dest)-at-len(b)
            b=b[:-i.imm_size]+off.to_bytes(i.imm_size,'little',signed=True)
        res+=b
    assert len(res)==len(old)-6 and sum(i.size for i in instructions(res))==len(res)
    assert [i.mnemonic for i in instructions(res)]==[i.mnemonic for _,i,b in parts if b]
    return res,loc
new,loc=generate()
def getmem(run,k):
    directory=D.parent/('original-boot/run%02d'%run)
    cp=directory/('checkpoint-%d.json'%k);j=ld(cp);b=(directory/('checkpoint-%d-RAM.gz'%k)).read_bytes()
    assert sha(b)==j['RAM_archive_SHA256']
    raw=gzip.decompress(b);assert sha(raw)==j['RAM_SHA256']
    return Memory(raw,j['phase']['CR3']),dict(checkpoint=sha(cp.read_bytes()),ram=sha(raw))
def binding(run,k):
    m,hashes=getmem(run,k);base=0x80400000
    entry=m.read(base+site,7)
    assert entry==b'\xe9'+struct.pack('<i',helper-site-5)+b'\x3b\xc3',entry.hex()
    assert m.read(base+helper,len(old))==old
    return dict(run=run,cp=k,entry=entry.hex(),**hashes)
def differential():
    u=dependency('unicorn');x=importlib.import_module('unicorn.x86_const')
    regs=[getattr(x,'UC_X86_REG_'+n) for n in 'EAX EBX ECX EDX ESI EDI EBP ESP EFLAGS'.split()]
    def cpu(b):
        m=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        for addr,n in [(0,0x400000),(0x80086000,0x4000),(0xc0200000,4096),(0xc0300000,4096)]:m.mem_map(addr,n)
        m.mem_write(helper,b);m.mem_write(site+5,b'\x3b\xc3')
        accesses=[]
        def mark(m,kind,where,size,value,_):
            if 0x8ff00<=where<0x90000:return
            accesses.append((kind,where,size,value if kind==u.UC_MEM_WRITE else 0))
        m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mark)
        m.hook_add(u.UC_HOOK_CODE,lambda m,a,n,q:m.emu_stop(),None,site,site)
        return m,accesses
    machines=[cpu(b) for b in (old,new)]
    def apply(pair,seed,pde,pte,mem):
        m,events=pair;events.clear();ptr=seed[2]
        for reg,value in zip(regs,seed):m.reg_write(reg,value)
        m.mem_write(site,b'\xe9'+struct.pack('<i',helper-site-5))
        m.mem_write(0xc0300800,struct.pack('<I',pde));m.mem_write(0xc020021c,struct.pack('<I',pte))
        if 0x80087000<=ptr<0x80088000:m.mem_write(ptr,struct.pack('<I',mem))
        m.emu_start(helper,site+5,count=105)
        end=m.reg_read(x.UC_X86_REG_EIP)
        assert end in (site,site+5),hex(end)
        before=[m.reg_read(a) for a in regs]
        if end==site+5:m.emu_start(site+5,site+7,count=1)
        after=[m.reg_read(a) for a in regs]
        return end,before,after,bytes(m.mem_read(site,5)),tuple(events)
    rng=random.Random(0x67aab4b);summary={'exchange':0,'fallback':0};dig=hashlib.sha256()
    for ptr,pd,pt in [(0x80087000+i,0x85003,0x87003) for i in (0,4,0x24,0xffc)]+[(0x80087000,0x85003,q) for q in (0,0x87001,0x87203,0x87403,0x87013,0xa0003,0x2000003)]+[(0x80087000,q,0x87003) for q in (0,1,0x85083,0x85013)]+[(q,0x85003,0x87003) for q in (0x80087ffd,0x7fffffff,0x8fff8,0xc0000100,0xffff)]:
        for n in range(64):
            v=[0,1,0xffffffff,0x80000000,0x7fffffff]
            a,b,c=[v[(n+i)%5] if n<5 else rng.getrandbits(32) for i in range(3)]
            seed=[a,rng.getrandbits(32),ptr,b,rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32),0x90000,2|(rng.getrandbits(12)&0xed5)]
            left,right=[apply(machine,seed,pd,pt,c) for machine in machines]
            assert left==right,(left,right);end,before,after,code,accesses=left
            if end==site:
                assert code==bytes.fromhex('0fb11175fb') and before==seed
                assert not any(e[1]==ptr for e in accesses)
                summary['fallback']+=1
            else:
                assert before==[c]+seed[1:8]+[(seed[-1]&~0x8d5)|0x44]
                assert [e for e in accesses if e[1]==ptr]==[(u.UC_MEM_READ,ptr,4,0),(u.UC_MEM_WRITE,ptr,4,b)]
                summary['exchange']+=1
            dig.update(repr(left).encode())
    assert summary==dict(exchange=256,fallback=1024),summary
    return dict(**summary,stream_sha=dig.hexdigest(),method='Unicorn x86-32, no actual paging, synthetic PTE reads, no TF, no asynchronous delivery. Stop before executing restored bytes. Compare all GPR, flags, external loads/writes excluding private frame and successor CMP.')
if __name__=='__main__':
    print('bytes',len(old),len(new))
    bindings=[binding(21,3)];print(bindings)
    outcome=differential();print(outcome)
    result=dict(bindings=bindings,original=old.hex(),candidate=new.hex(),manifest=sha(M.read_bytes()),helper=helper,site=site,differential=outcome,old_length=len(old),new_length=len(new),assembly=[[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in instructions(b)] for b in (old,new)],mapping=loc,integration=False)
    with (D/'exchange.json').open('x') as f:json.dump(result,f,indent=2)
