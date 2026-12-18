"""Differential execution of every emitted direct detour and startup selector.

Unicorn executes final PE bytes. Page-table admission is explicitly modeled;
this does not replace an actual NT boot, PnP or a physical 386 test.
"""
from pathlib import Path
from datetime import datetime, timezone
import sys,json,struct,random,hashlib,collections
from functools import lru_cache
import direct_386_backend as d
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *

R=Path(__file__).resolve().parent;OUT=R/'installer-v27'
REGS=dict(eax=UC_X86_REG_EAX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,ebx=UC_X86_REG_EBX,
          esp=UC_X86_REG_ESP,ebp=UC_X86_REG_EBP,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI)
MASK=0xffffffff
def put(u,at,v):u.mem_write(at,struct.pack('<I',v&MASK))
def get(u,at):return int.from_bytes(u.mem_read(at,4),'little')
def mapped(u):
    pages=set()
    def mapping(at,n):
        pending=[p for p in range(at&~4095,(at+n+4095)&~4095,4096) if p not in pages]
        if not pending:return
        first=last=pending[0]
        for page in pending[1:]+[None]:
            if page is not None and page==last+4096:last=page;continue
            u.mem_map(first,last-first+4096);pages.update(range(first,last+4096,4096))
            first=last=page
    return mapping

@lru_cache(maxsize=128)
def loaded(raw,base):
    p=d.pefile.PE(data=raw);p.relocate_image(base);return p.get_memory_mapped_image()

def select_test(raw,report,base,family=3,processors=1,corrupt=False):
    image=loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(0,4096);u.mem_write(0x138,bytes([family]))
    mapping(0x92000000,4096);u.mem_write(0x92000000,bytes([processors]))
    if 'cpu_count_iat' in report:put(u,base+report['cpu_count_iat'],0x92000000)
    else:
        p=d.pefile.PE(data=raw);at=next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeNumberProcessors')
        u.mem_write(base+at,bytes([processors]))
    stack=0x93008000;mapping(stack-4096,8192)
    values={name:(0x12345678*(j+1))&MASK for j,name in enumerate(REGS)};values['esp']=stack
    if 'gate_rva' in report:
        values['esi']=0x94000000;mapping(values['esi'],4096);u.mem_write(values['esi']+0x18,bytes([family]))
    for name,r in REGS.items():u.reg_write(r,values[name])
    flags=0x6d7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    if corrupt:
        x=report['selected'][0];u.mem_write(base+x['rva'],b'\x90')
    start=report.get('entry_rva',report.get('initializer_rva'))
    stop=report.get('original_entry_rva',report.get('gate_rva',0)+21)
    # Kernel selector rejoins cfg.gate+17 = gate_rva+21.
    u.emu_start(base+start,base+stop,count=2000000)
    assert u.reg_read(UC_X86_REG_EIP)==base+stop
    assert {name:u.reg_read(r) for name,r in REGS.items()}==values
    if 'gate_rva' not in report:assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    actual=[]
    for k,x in enumerate(report['selected']):
        b=bytes(u.mem_read(base+x['rva'],x['window_size']))
        expected=(b'\x90'+bytes.fromhex(x['window_bytes'])[1:]) if corrupt and k==0 else d.jump(x['rva'],x['thunk_rva'],x['window_size']) if family==3 and processors==1 else bytes.fromhex(x['window_bytes'])
        assert b==expected,(family,processors,k,x,b.hex(),expected.hex())
        actual.append(b)
    return len(actual)

def trial(raw,x,base,seed=0,cold=None,target_ea=None):
    image=loaded(raw,base);rng=random.Random(seed)
    values={r:rng.getrandbits(32) for r in REGS};values['esp']=0x93008000
    edge=[0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678,0xff,0xffffff00]
    old=edge[seed%8];ea=None
    if 'source_register' in x:values[x['source_register']]=edge[(seed+3)%8]
    if 'memory' in x:
        m=x['memory'];b=m['base'];ix=m['index'];scale=m['scale'];disp=m['displacement']
        target=0x81000140 if target_ea is None else target_ea
        if cold=='cross_page':target=0x81000ffe
        if cold=='low':target=0x40
        if cold=='user':target=0x11000140
        if ix and ix!='esp':values[ix]=0
        if b and b!='esp':values[b]=((target-disp)//(scale+1) if b==ix else target-disp-(values.get(ix,0)*scale if ix else 0))&MASK
        ea=(disp+(values[b] if b else 0)+(values[ix]*scale if ix else 0))&MASK
        if x['op']=='cmpxchg':
            if b=='eax' or ix=='eax':old=values['eax']^(0x80000000 if seed%2 else 0)
            else:values['eax']=old^(0x80000000 if seed%2 else 0)
    flags=0x202|([0,0x8d5,0x400,0xcd5,0x40,0x800,0x15,0x490][seed%8])
    if seed>=8:flags&=~0x200  # IF initially clear must remain clear.
    if cold=='tf':flags|=0x100
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=mapped(u);mapping(base,len(image));u.mem_write(base,image)
        mapping(values['esp']-4096,8192)
        for name,r in REGS.items():u.reg_write(r,values[name])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        if ea is not None:mapping(ea,8);put(u,ea,old)
        return u,mapping
    ip=base+x['rva'];end=ip+x['window_size']
    ref,_=fresh()
    if cold=='tf':ref.reg_write(UC_X86_REG_EFLAGS,flags&~0x100)
    ref.emu_start(ip,end,count=20)
    expected={name:ref.reg_read(r) for name,r in REGS.items()};expected_flags=ref.reg_read(UC_X86_REG_EFLAGS)
    expected_mem=bytes(ref.mem_read(ea,4)) if ea is not None else None
    u,mapping=fresh();u.mem_write(ip,d.jump(x['rva'],x['thunk_rva'],x['window_size']))
    if ea is not None:
        pd=0xc0300000+(ea>>22)*4;pt=0xc0000000+((ea>>10)&0x3ffffc)
        mapping(pd,4);mapping(pt,4)
        put(u,pd,0 if cold=='pde_missing' else 0x1000083 if cold=='large' else 0x1000007)
        pte=0x1000007
        special=dict(pte_missing=0,readonly=0x1000005,cow=0x1000205,prototype=0x1000407,
                     mmio=0xb8007,outside=0x2000007,cache=0x1000017,supervisor=0x1000003)
        put(u,pt,special.get(cold,pte))
    writes=[];seen=[];saved_tf=[]
    def trace(cpu,at,size,_):
        seen.append(at)
        if cold=='tf' and bytes(cpu.mem_read(at,size))==b'\x9d':
            sp=cpu.reg_read(UC_X86_REG_ESP);saved=get(cpu,sp);assert saved==flags
            saved_tf.append(saved);put(cpu,sp,saved&~0x100)
        if cold and at==ip and len(seen)>1:cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,trace)
    def store(cpu,access,at,size,value,_):
        if ea is not None and ea<=at<ea+4:writes.append((at,size,value&MASK))
    u.hook_add(UC_HOOK_MEM_WRITE,store)
    if cold=='tf':
        # Do not deliver intermediate #DBs in this software harness. Test the
        # emitted conditional using the saved flag bit, then compare state at
        # cold original PC; hardware stepping itself is not modeled.
        u.reg_write(UC_X86_REG_EFLAGS,flags&~0x100)
        # Begin after PUSHFD and overwrite its saved copy before CLI.
        u.reg_write(UC_X86_REG_ESP,values['esp']-4);put(u,values['esp']-4,flags)
        start=base+x['thunk_rva']+1
    else:start=ip
    u.emu_start(start,end,count=2000)
    got={name:u.reg_read(r) for name,r in REGS.items()}
    if cold:
        assert u.reg_read(UC_X86_REG_EIP)==ip,(cold,x,hex(u.reg_read(UC_X86_REG_EIP)))
        assert got==values,(cold,x,got,values)
        expected_cold_flags=flags&~0x100 if cold=='tf' else flags
        assert u.reg_read(UC_X86_REG_EFLAGS)==expected_cold_flags,(cold,x,hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(flags))
        if cold=='tf':assert saved_tf==[flags]
        assert bytes(u.mem_read(ip,x['window_size']))==bytes.fromhex(x['window_bytes'])
        if ea is not None:assert get(u,ea)==old and not writes
    else:
        assert got==expected,(x['op'],hex(x['rva']),seed,got,expected)
        assert u.reg_read(UC_X86_REG_EFLAGS)==expected_flags,(x,seed,hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(expected_flags))
        assert bytes(u.mem_read(ip,x['window_size']))==d.jump(x['rva'],x['thunk_rva'],x['window_size'])
        if ea is not None:
            assert bytes(u.mem_read(ea,4))==expected_mem
            assert len(writes)==1 and writes[0][0:2]==(ea,4),(x,seed,writes)
    # No hot operation executes CPUID, performs a family check, or takes #UD.
    return len(seen)

def function_trial(raw,x,base,seed):
    """Full original exported ByteSwap call versus its whole-function detour."""
    rng=random.Random(seed);values={r:rng.getrandbits(32) for r in REGS};values['esp']=0x93008000
    flags=2|([0,0x202,0x8d5,0xcd7,0x602,0xed7,0x800,0x415][seed%8]);stop=0x95000000
    def fresh(patched):
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=mapped(u);image=loaded(raw,base)
        mapping(base,len(image));u.mem_write(base,image);mapping(values['esp']-4096,8192);mapping(stop,4096)
        put(u,values['esp'],stop)
        if patched:u.mem_write(base+x['rva'],d.jump(x['rva'],x['thunk_rva'],x['window_size']))
        for name,r in REGS.items():u.reg_write(r,values[name])
        u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+x['rva'],stop,count=100)
        assert u.reg_read(UC_X86_REG_EIP)==stop
        return ({name:u.reg_read(r) for name,r in REGS.items()},u.reg_read(UC_X86_REG_EFLAGS))
    assert fresh(False)==fresh(True),(x,seed)

def main():
    report=json.loads((OUT/'direct-drivers.json').read_text());modules=[];total=0
    kernels_only='--kernels-only' in sys.argv
    previous=None
    if kernels_only:
        previous=json.loads((R/'reports/iteration27-direct-tests.json').read_text())
        assert previous['status']=='PASS'
        for row in previous['modules']:
            if Path(row['path']).name not in ('ntoskrnl.exe','ntkrnlmp.exe'):
                assert d.sha(Path(row['path']).read_bytes())==row['sha256']
                modules.append(row);total+=row['cases']
    work=[] if kernels_only else [(Path(row['path']),row) for row in report['modules'] if row.get('path')]
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        path=OUT/name
        if path.exists():
            m=json.loads(path.with_name(name+'.manifest.json').read_text());work.append((path,m['direct_privileged_backend']))
    for path,row in work:
        raw=path.read_bytes();count=0
        for base in (0x80400000,0xf1400000):
            for family,cpus in ((3,1),(4,1),(5,1),(6,1),(255,1),(3,2),(3,0)):
                select_test(raw,row,base,family,cpus);count+=1
            select_test(raw,row,base,corrupt=True);count+=1
        for x in row['selected']:
            if x.get('function_template'):
                for seed in range(64):function_trial(raw,x,0x80400000 if seed%2 else 0xf1400000,seed);count+=1
                continue
            for seed in range(16):trial(raw,x,0xf1400000 if seed%2 else 0x80400000,seed);count+=1
            if 'memory' in x:
                guards=['pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache','tf']
                if x['memory']['base'] and x['memory']['base']!='esp' and not x['memory']['index']:guards+=['cross_page','low']
                for cold in guards:trial(raw,x,0x80400000,1,cold);count+=1
        total+=count;modules.append(dict(path=str(path),sha256=d.sha(raw),sites=len(row['selected']),cases=count,passed=True))
        print(path.name,len(row['selected']),count,'PASS',flush=True)
    out=dict(utc=datetime.now(timezone.utc).isoformat(),status='PASS',cases=total,modules=modules,
             limits='Unicorn native differential with modeled PTEs; no physical 386, full MM, loader or PnP validation')
    (R/'reports/iteration27-direct-tests.json').write_text(json.dumps(out,indent=2)+'\n')
    print('TOTAL',total,flush=True)

if __name__=='__main__':main()
