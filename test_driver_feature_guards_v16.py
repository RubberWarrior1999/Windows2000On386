"""Execute original CPU feature gates and validate protected CPUID probes.

No VM access. EFLAGS AC/ID mutability is explicitly modeled; Unicorn has no
386 CPU model. SEH filters/continuations are exercised as components, not as a
claim that the full OS exception dispatcher has been simulated.
"""
from pathlib import Path
import sys, json, struct, hashlib, datetime
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
inventory=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
rows=[]

def module(name):
    m=next(x for x in inventory if x['name']==name and x['installed'])
    raw=Path(m['binary']).read_bytes();assert hashlib.sha256(raw).hexdigest()==m['sha256']
    p=pefile.PE(data=raw);return m,p,p.get_memory_mapped_image()

def fresh(p,image,args=()):
    u=Uc(UC_ARCH_X86,UC_MODE_32);base=p.OPTIONAL_HEADER.ImageBase
    u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    u.mem_map(0x70000000,0x10000);u.mem_map(0x71000000,4096)
    sp=0x70008000;u.mem_write(sp,struct.pack('<'+'I'*(len(args)+1),0x71000000,*args))
    u.reg_write(UC_X86_REG_ESP,sp);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    return u,base,sp

for name,entry,args,expected in [('update.sys',0x3a5,(),0x300),
                                ('lvcam.sys',0x6dee,(0,0),0),
                                ('lvcodek.sys',0x5ca,(),0)]:
    m,p,image=module(name)
    for family in ([3,4] if name=='update.sys' else [3]):
        for initial in [0x202,0x246,0x297]:
            u,base,sp=fresh(p,image,args);u.reg_write(UC_X86_REG_EFLAGS,initial)
            visited=[]
            def hook(cpu,a,n,_):
                b=bytes(cpu.mem_read(a,min(n,2)))
                if b==b'\x0f\xa2':raise AssertionError((name,'CPUID reached without support'))
                if b[:1]==b'\x9c':
                    immutable=0x200000|(0x40000 if family==3 else 0)
                    cpu.reg_write(UC_X86_REG_EFLAGS,cpu.reg_read(UC_X86_REG_EFLAGS)&~immutable)
                visited.append(a-base)
            u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+entry,0x71000000,count=1000)
            assert u.reg_read(UC_X86_REG_EIP)==0x71000000
            assert u.reg_read(UC_X86_REG_EAX)==(0x400 if family==4 else expected)
            assert u.reg_read(UC_X86_REG_ESP)==sp+4+4*len(args)
            rows.append(dict(module=name,sha256=m['sha256'],test='AC_ID_gate',family=family,
                             initial_flags=hex(initial),cpuid_executed=False,passed=True))

# TCPIP asks for SystemProcessorInformation before reaching its third CPUID.
m,p,image=module('tcpip.sys')
iat=next(e.address for ds in p.DIRECTORY_ENTRY_IMPORT for e in ds.imports
         if e.name==b'ZwQuerySystemInformation')
for family in [3,4]:
    u,base,sp=fresh(p,image);stub=0x72000000;u.mem_map(stub,4096)
    u.mem_write(iat,struct.pack('<I',stub));calls=[]
    def query(cpu,a,n,_):
        if bytes(cpu.mem_read(a,min(n,2)))==b'\x0f\xa2':raise AssertionError('TCPIP CPUID on pre-Pentium')
        if a==stub:
            esp=cpu.reg_read(UC_X86_REG_ESP)
            ret,cls,buf,size,returned=struct.unpack('<5I',bytes(cpu.mem_read(esp,20)))
            assert cls==1 and size==12
            cpu.mem_write(buf,struct.pack('<6H',0,family,0,0,0,0))
            if returned:cpu.mem_write(returned,struct.pack('<I',12))
            cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_ESP,esp+20)
            cpu.reg_write(UC_X86_REG_EIP,ret);calls.append(cls)
    u.hook_add(UC_HOOK_CODE,query);u.emu_start(base+0x48dba,0x71000000,count=1000)
    assert calls==[1] and u.reg_read(UC_X86_REG_EAX)==0xc000009a
    rows.append(dict(module='tcpip.sys',sha256=m['sha256'],test='SystemProcessorInformation_gate',
                     family=family,cpuid_executed=False,passed=True))

# Four identical crypto feature probes deliberately use CPUID under SEH.
# Verify exact scope-table filter/handler addresses, execute filter returning
# EXCEPTION_EXECUTE_HANDLER and execute handler clearing the feature flag.
for name in ['fips.sys','ksecdd.sys','srv.sys','tcpip.sys']:
    m,p,image=module(name);base=p.OPTIONAL_HEADER.ImageBase
    cp=next(s['rva'] for s in m['sites'] if s['op']=='cpuid' and s['evidence']=='control-flow-reached')
    probe=image.rfind(b'\x55\x8b\xec',max(0,cp-50),cp);assert probe>=0
    callers=[a for a in range(len(image)-4) if image[a]==0xe8
             and a+5+struct.unpack_from('<i',image,a+1)[0]==probe]
    assert len(callers)==1;call=callers[0]
    root=image.rfind(b'\x55\x8b\xec',max(0,call-160),call)
    assert image[root:root+6]==b'\x55\x8b\xec\x6a\xff\x68'
    scope=struct.unpack_from('<I',image,root+6)[0]-base
    enclosing,filter_va,handler_va=struct.unpack_from('<3I',image,scope)
    assert enclosing==0xffffffff and image[call-8:call-4]==b'\x83\x65\xfc\x00'
    assert image[filter_va-base:filter_va-base+4]==b'\x6a\x01\x58\xc3'
    u,_,sp=fresh(p,image);u.emu_start(filter_va,0x71000000,count=100)
    assert u.reg_read(UC_X86_REG_EAX)==1 and u.reg_read(UC_X86_REG_EIP)==0x71000000
    u,_,sp=fresh(p,image);ebp=sp-0x100;u.reg_write(UC_X86_REG_EBP,ebp)
    u.mem_write(ebp-0x18,struct.pack('<I',sp-0x200));u.mem_write(ebp-0x1c,b'\xff')
    # MOV ESP,[EBP-18]; AND BYTE PTR [EBP-1C],0; subsequent code resumes.
    assert image[handler_va-base:handler_va-base+7]==bytes.fromhex('8b65e88065e400')
    u.emu_start(handler_va,handler_va+7,count=100)
    assert bytes(u.mem_read(ebp-0x1c,1))==b'\0'
    rows.append(dict(module=name,sha256=m['sha256'],test='CPUID_SEH_filter_and_continuation',
                     protected_call_rva=hex(call),probe_rva=hex(probe),scope_rva=hex(scope),
                     filter_rva=hex(filter_va-base),handler_rva=hex(handler_va-base),passed=True))

# Win32k queries PF_MMX_INSTRUCTIONS_AVAILABLE (argument 3), stores the result
# and selects ordinary drawing functions when it is false. Exercise each
# selector that references this exact feature flag, plus the guarded MMX copy.
m,p,image=module('win32k.sys')
iat=next(e.address for ds in p.DIRECTORY_ENTRY_IMPORT for e in ds.imports
         if e.name==b'ExIsProcessorFeaturePresent')
for available in [0,1]:
    u,base,sp=fresh(p,image);stub=0x72000000;u.mem_map(stub,4096)
    u.mem_write(iat,struct.pack('<I',stub));calls=[]
    def feature(cpu,a,n,_):
        if a==stub:
            esp=cpu.reg_read(UC_X86_REG_ESP);ret,arg=struct.unpack('<2I',bytes(cpu.mem_read(esp,8)))
            assert arg==3;calls.append(arg);cpu.reg_write(UC_X86_REG_EAX,available)
            cpu.reg_write(UC_X86_REG_ESP,esp+8);cpu.reg_write(UC_X86_REG_EIP,ret)
    u.hook_add(UC_HOOK_CODE,feature);u.emu_start(base+0xb2d03,0x71000000,count=100)
    assert calls==[3] and u.reg_read(UC_X86_REG_EAX)==available
    rows.append(dict(module='win32k.sys',sha256=m['sha256'],test='MMX_feature_query',
                     modeled_feature_available=available,passed=True))
for start,end,mmx_target in [(0xb2d46,0xb2d8b,0xa010cd7e),(0xb2d69,0xb2d8b,0xa010ced1),
                             (0xb305e,0xb30aa,0xa010d028),(0xb308c,0xb30aa,0xa010d255),
                             (0xb30e5,0xb3102,0xa010d49a)]:
    for available in [0,1]:
        u,base,sp=fresh(p,image);obj=0x70001000;original=0xa0100000
        u.reg_write(UC_X86_REG_ECX,obj);u.reg_write(UC_X86_REG_EAX,0)
        u.reg_write(UC_X86_REG_EDI,0);u.reg_write(UC_X86_REG_ESI,1)
        u.mem_write(obj+0x14,struct.pack('<I',original));u.mem_write(sp+0x2c,struct.pack('<I',8))
        u.mem_write(0xa017ad34,struct.pack('<I',available))
        u.emu_start(base+start,base+end,count=100)
        assert u.reg_read(UC_X86_REG_EIP)==base+end
        assert int.from_bytes(u.mem_read(obj+0x14,4),'little')==(mmx_target if available else original)
        rows.append(dict(module='win32k.sys',sha256=m['sha256'],test='MMX_drawing_dispatch',
                         selector_rva=hex(start),modeled_feature_available=available,
                         selected_MMX=bool(available),passed=True))
for start,end in [(0x26cf6,0x26d26),(0x26e8c,0x26ea6),(0x13b009,0x13b040)]:
    u,base,sp=fresh(p,image);u.reg_write(UC_X86_REG_EBP,sp-0x100)
    u.reg_write(UC_X86_REG_EAX,0);u.mem_write(0xa017ad34,b'\0'*4)
    visited=[]
    u.hook_add(UC_HOOK_CODE,lambda cpu,a,n,_:visited.append(a-base))
    u.emu_start(base+start,base+end,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==base+end
    assert 0x13b01b not in visited
    rows.append(dict(module='win32k.sys',sha256=m['sha256'],test='MMX_copy_or_FP_state_gate',
                     selector_rva=hex(start),modeled_feature_available=0,passed=True))

report=dict(status='PASS',utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),cases=len(rows),
            results=rows,guest_modified=False,limits='Feature gates use explicitly modeled AC/ID behavior and stubbed system information. SEH filter and handler component tests do not emulate full exception dispatch or device initialization.')
out=R/'reports'/('v16-feature-guards-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.json')
out.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
