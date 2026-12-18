"""NT 5.0 IO allocation arithmetic on a private synthetic MDL body. Never write an image."""
from clock_common import *
from perf_storage_objects_v59 import Memory
import gzip,random,struct
def main():
    pe=dependency('pefile').PE(data=read(ACTIVE/'ntoskrnl.exe'),fast_load=True)
    pe.parse_data_directories(directories=[0])
    assert export(pe,'IoAllocateMdl')==0x1d698 and export(pe,'IoFreeMdl')==0x1e700
    prefix=pe.get_data(0x1d698,0x60)
    assert prefix.hex()=='558bec518b450c535657a9000000800f858b0000008b7d0833f68bdf33c981e3ff0f00008975fc8d8418ff0f0000c1e80c83f81776138d04851c0000003dffff00008945087619eb576a02c745fc08000000c7450878000000e8b6f8feff8bc8'
    original=pe.get_data(0x1d73c,65)
    assert original.hex()=='8b450c832100480b75fc8bd06681e700f081e2ff0f000089791003d3895918c1ea0cc1e80c03d0668971068d049520000000668941048b450c8941148b451885c0'
    compact=original.replace(bytes.fromhex('81e2ff0f0000'),b'').replace(bytes.fromhex('c1e80c03d0'),b'')
    assert len(compact)==54
    free=pe.get_data(0x1e700,0x35)
    assert free.hex()=='568b742408f6460620740956ff760ce8b8950100668b4606a808740ff6c440750a566a02e88944ffffeb0656e8f3c304005ec20400'
    folder=V67/'original-boot'/'run20'
    cp=load(folder/'checkpoint-3.json');ram=gzip.decompress(read(folder/'checkpoint-3-RAM.gz'))
    assert sha(ram)==cp['RAM_SHA256']
    m=Memory(ram,cp['phase']['CR3'])
    windows={hex(at):m.read(0x80400000+at,len(raw))==raw for at,raw in [(0x1d698,prefix),(0x1d73c,original),(0x1e700,free)]}
    print('RAM',windows)
    z,rows,goal=proofset('mdl')
    n,o=z.BitVecs('length offset',32)
    t=n-1
    split=z.LShR(t,12)+z.LShR((t&4095)+o,12)
    simple=z.LShR(t+o,12)
    dom=[z.ULT(n,0x80000000),z.ULT(o,4096)]
    pages=z.LShR(n+o+4095,12)
    eligible=z.ULE(pages*4+28,65535)
    goal('positive',dom+[n!=0],split!=simple)
    goal('capacity',dom+[eligible,n!=0],z.Or(pages!=simple+1,z.UGT(simple*4+32,z.If(z.ULE(pages,23),z.BitVecVal(120,32),pages*4+28))))
    goal('always-same-size-field',dom,z.Extract(15,0,split*4+32)!=z.Extract(15,0,simple*4+32))
    goal('zero-length-EDX',dom+[n==0,o==1],split!=simple,'sat')
    goal('fault-EAX-at-flags-store',dom+[n==2,o==1],z.LShR(t,12)!=t,'sat')
    u=dependency('unicorn')
    from unicorn import x86_const as X
    regs={r:getattr(X,'UC_X86_REG_'+r)for r in ['EAX','EBX','ECX','EDX','EDI','ESI','ESP','EBP','EFLAGS']}
    def execute(data,n,o,flags,irp):
        em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        em.mem_map(0x10000,0x3000)
        em.mem_write(0x10000,data)
        em.mem_write(0x11000,b'\x55'*128)
        # EBP-4, EBP, EBP+4, EBP+8, EBP+C (length), +10, +14, +18 (IRP)
        em.mem_write(0x127fc,struct.pack('<8I',flags,0,0,0,n,0,0,irp))
        assert int.from_bytes(em.mem_read(0x1280c,4),'little')==n
        init=dict(EAX=0xf0f0f0f0,EBX=o,ECX=0x11000,EDX=0,EDI=0x150000+o,ESI=0,ESP=0x12700,EBP=0x12800,EFLAGS=0x202)
        for r,v in init.items():em.reg_write(regs[r],v)
        events=[]
        def log(em,op,addr,size,value,user):
            val=value&((1<<(8*size))-1) if op==u.UC_MEM_WRITE else int.from_bytes(em.mem_read(addr,size),'little')
            events.append(('W' if op==u.UC_MEM_WRITE else 'R',addr,size,val))
        em.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,log)
        em.emu_start(0x10000,0x10000+len(data),count=40)
        assert em.reg_read(X.UC_X86_REG_EIP)==0x10000+len(data)
        result={r:em.reg_read(i)for r,i in regs.items()}
        result['EFLAGS'] &= ~16  # AF undefined at final TEST
        result['body']=bytes(em.mem_read(0x11000,128)).hex()
        result['events']=events
        return result
    tests=[];bad=[]
    for off in [0,1,15,127,1024,2047,4094,4095]:
        for length in sorted(set([0,1,2,4095,4096,4097,23*4096-off,23*4096-off+1,16376*4096-off])):
            for irp in [0,0x150000]:
                flags=8 if (off+length+4095)>>12<=23 else 0
                a=execute(original,length,off,flags,irp);b=execute(compact,length,off,flags,irp)
                assert a==dict(b,EDX=a['EDX'])
                if a!=b:
                    assert length==0 and off!=0
                    bad.append(dict(n=length,offset=off,irp=irp,old=a['EDX'],new=b['EDX']))
                if length>0:
                    assert a==b and a['EDX']==(length-1+off)>>12
                tests.append(dict(n=length,offset=off,irp=irp,equal=a==b,sha=sha(json.dumps([a,b],sort_keys=True).encode())))
    print('positive',sum(t['n']>0 for t in tests),'negative EDX',len(bad),len(tests))
    print(save('mdl.json',dict(sources=SOURCES,versions=[u.__version__,z.get_version_string()],rva='0x1d73c',ram_run20_cp3=windows,
          original=original.hex(),compact=compact.hex(),reclaimed_if_proved=11,certified=0,proofs=rows,tests=tests,counterexamples=bad,
          scope='Private synthetic object after allocation only. Normal continuation at TEST. Unknown remaining entries, n=0 reachability, flags at faults, stack and body validity, ownership, performance. No certified deployment.')))
if __name__=='__main__':main()
