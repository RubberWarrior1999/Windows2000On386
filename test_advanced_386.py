"""Execute final image selectors and every emitted direct block independently.

Unicorn models CPU instructions; synthetic page tables explicitly model the
admission contract. This is not a replacement for a Windows/physical 386 boot.
"""
import sys,json,struct,collections,copy
from functools import lru_cache
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_UNMAPPED,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from unicorn.x86_const import *
ITER=int(next((s.split('=')[1] for s in sys.argv if s.startswith('--iteration=')),'31'))
OUT=d.R/f'installer-v{ITER}';REPORT=d.R/f'reports/iteration{ITER}-advanced-tests.json'
STACK=0x93008000
@lru_cache(maxsize=100)
def image_base(raw):return d.pefile.PE(data=raw,fast_load=True).OPTIONAL_HEADER.ImageBase

def selector(raw,row,base,family,cpus,corrupt=False):
    image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(0,4096);u.mem_write(0x138,bytes([family]))
    mapping(0x92000000,4096);u.mem_write(0x92000000,bytes([cpus]))
    if row.get('cpu_count_iat') is not None:t.put(u,base+row['cpu_count_iat'],0x92000000)
    else:
        p=d.pefile.PE(data=raw);at=next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeNumberProcessors')
        u.mem_write(base+at,bytes([cpus]))
    mapping(STACK-8192,16384);values={n:0x81000140+4*j for j,n in enumerate(t.REGS)};values['esp']=STACK
    if 'gate_rva' in row:
        values['esi']=0x94000000;mapping(values['esi'],4096);u.mem_write(values['esi']+0x18,bytes([family]))
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    flags=0x6d7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    if corrupt:u.mem_write(base+row['selected'][0]['rva'],b'\xcc')
    before=bytearray(u.mem_read(base,len(image)))
    start=row.get('entry_rva',row.get('initializer_rva'));end=row.get('original_entry_rva',row.get('gate_rva',0)+21)
    u.emu_start(base+start,base+end,count=4000000)
    assert u.reg_read(UC_X86_REG_EIP)==base+end
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==values
    if 'gate_rva' not in row:assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    expected=bytearray(before)
    if family==3 and cpus==1:
        # Two-pass validation deliberately checks all traces before publishing.
        admissible=[];delta=base-image_base(raw)
        for x in row['selected']:
            good=True
            for g in [x]+x.get('extra_guards',[]):
                want=bytearray.fromhex(g['window_bytes'])
                for at in g.get('relocations',[]):
                    off=at-g['rva'];struct.pack_into('<I',want,off,(int.from_bytes(want[off:off+4],'little')+delta)&0xffffffff)
                good &= bytes(before[g['rva']:g['rva']+len(want)])==bytes(want)
            admissible.append(good)
        for x,good in zip(row['selected'],admissible):
            if good:
                n=x.get('patch_size',x['window_size']);expected[x['rva']:x['rva']+n]=d.jump(x['rva'],x['thunk_rva'],n)
    for x in row['selected']:
        n=x['window_size'];assert bytes(u.mem_read(base+x['rva'],n))==bytes(expected[x['rva']:x['rva']+n]),(row.get('module'),hex(x['rva']),family,cpus)

def block(raw,x,base,seed=0,force_cold=False):
    """Reference executes original bytes; experiment executes final PE helper."""
    image=t.loaded(raw,base);preferred=image_base(raw)
    source=bytearray.fromhex(x['window_bytes'])
    for at in x.get('relocations',[]):
        off=at-x['rva'];struct.pack_into('<I',source,off,(int.from_bytes(source[off:off+4],'little')+base-preferred)&0xffffffff)
    ip=base+x['rva'];end=ip+len(source)
    values={n:0x81000140+0x80*j+(seed*4) for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100)
    if seed%3==1:values.update(eax=0,ecx=0,edx=0)
    flags=[0x202,0xed7,0x402,0x8d7][seed%4]
    pages={};initial_writes={};ref_writes=[]
    def data_page(at):
        page=at&~4095
        return bytes().join(struct.pack('<I',0x81001000+((off+seed*4)&0xffc)) for off in range(0,4096,4))
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);mapping(base,len(image));u.mem_write(base,image)
        mapping(STACK-0x10000,0x20000)
        # Real reference stack values are deterministic valid pointers.
        for page in range(STACK-0x10000,STACK+0x10000,4096):u.mem_write(page,data_page(page))
        t.put(u,STACK,0x95000000);t.put(u,STACK+4,0x95000000)
        for n,r in t.REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        if x.get('op')=='bswap_mmx_copy':
            # Unicorn's public MMn register access is a no-op. Initialize and
            # snapshot real MMX instructions through ordinary mapped memory.
            mapping(0x97000000,8192)
            for n in range(8):u.mem_write(0x97001000+n*8,struct.pack('<Q',(0x123456789abcdef0+n*0x12345+seed)&0xffffffffffffffff))
            pre=d.asm(';'.join(f'movq mm{n},qword ptr [{0x97001000+n*8}]' for n in range(8)),0x97000000)
            u.mem_write(0x97000000,pre);u.emu_start(0x97000000,0x97000000+len(pre),count=100)
        return u,mapping
    ref,rm=fresh();ref.mem_write(ip,bytes(source));trace=[];truncated=[False];reads=[]
    extra_nodes={base+i['rva'] for i in x.get('proof',{}).get('instructions',[])}
    def unmapped(cpu,access,at,size,value,_):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            rm(page,4096);raw_page=data_page(page);cpu.mem_write(page,raw_page);pages[page]=raw_page
        return True
    def rcode(cpu,at,size,_):
        if not ip<=at<end and at not in extra_nodes:cpu.emu_stop();return
        trace.append(at)
        if len(trace)>100:truncated[0]=True;cpu.emu_stop()
    def rwrite(cpu,access,at,size,value,_):ref_writes.append((at,size))
    ref.hook_add(UC_HOOK_MEM_UNMAPPED,unmapped);ref_code_hook=ref.hook_add(UC_HOOK_CODE,rcode);ref.hook_add(UC_HOOK_MEM_WRITE,rwrite)
    ref.hook_add(UC_HOOK_MEM_READ,lambda cpu,access,at,size,value,unused:reads.append(at))
    ref.emu_start(ip,0,count=1024)
    if truncated[0]:return 'reference_loop'
    actual,am=fresh()
    for page,data in pages.items():am(page,4096);actual.mem_write(page,data)
    # Admit every explicitly mapped ordinary-RAM page. Invalid address classes
    # stay inadmissible and must restore the original prefix without writes.
    addresses=list(pages)+[STACK,STACK+0x100]+[at for at,n in ref_writes]+reads
    for va in addresses:
        pd=0xc0300000+(va>>22)*4;pt=0xc0000000+((va>>10)&0x3ffffc);am(pd,4);am(pt,4)
        t.put(actual,pd,0x1000007);t.put(actual,pt,0 if force_cold else 0x1000007)
    n=x.get('patch_size',x['window_size']);actual.mem_write(ip,d.jump(x['rva'],x['thunk_rva'],n))
    stopped=[];observed_writes=[];steps=[]
    def acode(cpu,at,size,_):
        steps.append(at)
        if at==ip and len(steps)>1:
            if bytes(cpu.mem_read(ip,n))==bytes(source[:n]):stopped.append('cold');cpu.emu_stop();return
        if at==ref.reg_read(UC_X86_REG_EIP):stopped.append('exit');cpu.emu_stop()
    def awrite(cpu,access,at,size,value,_):
        if not STACK-0x10000<=at<STACK and not base<=at<base+len(image):observed_writes.append((at,size))
    actual_code_hook=actual.hook_add(UC_HOOK_CODE,acode);actual.hook_add(UC_HOOK_MEM_WRITE,awrite)
    try:actual.emu_start(ip,0,count=40000)
    except Exception as ex:raise AssertionError((hex(x['rva']),seed,str(ex),hex(actual.reg_read(UC_X86_REG_EIP))))
    assert stopped,(hex(x['rva']),'did not terminate',hex(actual.reg_read(UC_X86_REG_EIP)))
    got={n:actual.reg_read(r) for n,r in t.REGS.items()}
    if stopped[0]=='cold':
        assert got==values,(hex(x['rva']),'cold registers',got,values)
        assert actual.reg_read(UC_X86_REG_EFLAGS)==flags,(hex(x['rva']),'cold flags')
        assert not observed_writes,(hex(x['rva']),'published writes on rejected block',observed_writes)
        assert bytes(actual.mem_read(ip,n))==bytes(source[:n])
        return 'cold'
    want={n:ref.reg_read(r) for n,r in t.REGS.items()}
    assert got==want,(hex(x['rva']),seed,'registers',got,want)
    assert actual.reg_read(UC_X86_REG_EFLAGS)==ref.reg_read(UC_X86_REG_EFLAGS),(hex(x['rva']),seed,'flags',hex(actual.reg_read(UC_X86_REG_EFLAGS)),hex(ref.reg_read(UC_X86_REG_EFLAGS)))
    if x.get('op')=='bswap_mmx_copy':
        actual.hook_del(actual_code_hook);ref.hook_del(ref_code_hook)
        dump=d.asm(';'.join(f'movq qword ptr [{0x97001400+n*8}],mm{n}' for n in range(8)),0x97000200)
        snapshots=[]
        for cpu in (actual,ref):
            cpu.mem_write(0x97000200,dump);cpu.emu_start(0x97000200,0x97000200+len(dump),count=100)
            snapshots.append(bytes(cpu.mem_read(0x97001400,64)))
        assert snapshots[0]==snapshots[1]
    for at,size in ref_writes:
        assert bytes(actual.mem_read(at,size))==bytes(ref.mem_read(at,size)),(hex(x['rva']),seed,'memory',hex(at))
    return 'direct'

def main():
    drivers=json.loads((OUT/'direct-drivers.json').read_text());work=[(Path(x['path']),x) for x in drivers['modules'] if x.get('path')]
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        path=OUT/name
        if path.exists():work.append((path,json.loads((OUT/(name+'.manifest.json')).read_text())['direct_privileged_backend']))
    rows=[];total=0;reused={}
    reuse=next((s.split('=',1)[1] for s in sys.argv if s.startswith('--reuse=')),None)
    if reuse:
        prior=json.loads(Path(reuse).read_text());assert prior['status']=='PASS'
        reused={x['sha256']:x for x in prior['modules']}
    for path,row in work:
        raw=path.read_bytes();count=0;outcomes=collections.Counter()
        digest=d.sha(raw)
        if digest in reused:
            previous=dict(reused[digest],path=str(path),reused_from=str(Path(reuse).resolve()))
            rows.append(previous);total+=previous['cases'];print(path.name,'unchanged exact hash: reused PASS',flush=True);continue
        for base in (0x80400000,0xf1400000):
            for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
                selector(raw,row,base,family,cpus);count+=1
            selector(raw,row,base,3,1,True);count+=1
        for index,x in enumerate(row['selected']):
            if index%100==0:print(path.name,'direct block',index,'/',len(row['selected']),flush=True)
            if x.get('ir'):
                for seed in range(4):
                    outcomes[block(raw,x,0xf1400000 if seed%2 else 0x80400000,seed)]+=1;count+=1
                outcomes[block(raw,x,0x80400000,0,True)]+=1;count+=1
            elif x.get('function_template'):
                for seed in range(16):t.function_trial(raw,x,0xf1400000 if seed%2 else 0x80400000,seed);count+=1
            elif x.get('op')=='bswap_mmx_copy':
                for seed in range(4):outcomes[block(raw,x,0xf1400000 if seed%2 else 0x80400000,seed)]+=1;count+=1
            else:
                for seed in range(8):t.trial(raw,x,0xf1400000 if seed%2 else 0x80400000,seed);count+=1
                if 'memory' in x:
                    for guard in ('pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache'):
                        t.trial(raw,x,0x80400000,1,guard);count+=1
        total+=count;rows.append(dict(path=str(path),sha256=d.sha(raw),plans=len(row['selected']),cases=count,outcomes=dict(outcomes),passed=True))
        print(path.name,count,dict(outcomes),'PASS',flush=True)
        REPORT.write_text(json.dumps(dict(status='RUNNING',cases=total,modules=rows),indent=2)+'\n')
    REPORT.write_text(json.dumps(dict(status='PASS',cases=total,modules=rows,limits='Instruction emulation and explicitly modeled page tables; no live Windows boot validation'),indent=2)+'\n')
    print('TOTAL',total,'PASS',flush=True)

if __name__=='__main__':main()
