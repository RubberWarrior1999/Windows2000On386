"""Read-only provenance and executable branch tests for the LSASS CX8 cause.

No VM/disk writes. Unicorn runs original LSASRV branch bytes with mocked Win32
API responses. CPU family is input data, not a claim of full-machine emulation.
"""
from pathlib import Path
import sys, struct, hashlib, json, io, subprocess
R = Path(__file__).resolve().parent
sys.path[:0] = [str(R.parent/'xp486-cpuid/tools/python'), str(R.parent/'nt4-386-audit')]
import pefile, pycdlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
from inspect_setup_registry import Hive
O = R/'reports/lsass-lfh-selection'; O.mkdir(exist_ok=True)
sha = lambda b: hashlib.sha256(b).hexdigest()
original = json.loads((R/'reports/source-manifest.json').read_text())
first = json.loads((R/'reports/iteration1-iso.json').read_text())
site = int(first['iso_absolute_offset'],16)
h = hashlib.sha256(); actual = hashlib.sha256(); offset = 0
with Path(first['output']).open('rb') as f:
    while chunk := f.read(1<<20):
        actual.update(chunk)
        if offset <= site < offset+len(chunk):
            b=bytearray(chunk); assert b[site-offset:site-offset+2] == bytes.fromhex('eb0b')
            b[site-offset]=0x74; chunk=bytes(b)
        h.update(chunk); offset+=len(chunk)
assert actual.hexdigest()==first['output_sha256']
assert h.hexdigest()==original['sha256']==first['source_sha256']
report={'source_provenance':{'v1_sha256':actual.hexdigest(), 'virtual_reversal_of_only_loader_byte_sha256':h.hexdigest(), 'matches_original_source_manifest':True}}
infdata={}; c=pycdlib.PyCdlib(); c.open(first['output'])
for name in ['HIVESFT.INF','LSASRV.DL_','NTDLL.DLL']:
    b=io.BytesIO(); c.get_file_from_iso_fp(b,iso_path='/I386/'+name); raw=b.getvalue()
    (O/name.lower()).write_bytes(raw); infdata[name]=raw
c.close()
subprocess.run(['expand.exe','-r',str(O/'lsasrv.dl_'),str(O)],check=True,capture_output=True)
assert (O/'lsasrv.dll').read_bytes()==(R/'reports/v10-wait-investigation-a/lsasrv.dll').read_bytes()
assert infdata['NTDLL.DLL']==(R/'expanded/ntdll.dll').read_bytes()
txt=infdata['HIVESFT.INF'].decode('utf-16') if infdata['HIVESFT.INF'][:2]==b'\xff\xfe' else infdata['HIVESFT.INF'].decode('cp1252')
lines=[{'line':i,'text':s} for i,s in enumerate(txt.splitlines(),1) if 'UseLowFragHeap' in s or s.strip().startswith('USPTAG =')]
assert any('UseLowFragHeap' in x['text'] and '0x1' in x['text'] for x in lines)
report['inherited_inf']={'sha256':sha(infdata['HIVESFT.INF']),'lines':lines}
c=pycdlib.PyCdlib(); c.open(str(R.parent/'Windows 2000 - 386 installer v11 experimental.iso'));b=io.BytesIO();c.get_file_from_iso_fp(b,iso_path='/I386/HIVESFT.INF');c.close()
assert b.getvalue()==infdata['HIVESFT.INF'];report['v11_hivesft_identical_to_original']=True
hive=Hive((R/'reports/v7-installed-boot/winnt.1-system32-config-system').read_bytes())
value=hive.values(hive.key('ControlSet001\\Control\\Lsa'))['UseLowFragHeap'];assert value['value']==1
report['pre_v11_installed_registry']={'path':'ControlSet001\\Control\\Lsa\\UseLowFragHeap',**value}
sys.argv=['x','lsass-diag-nologo-a-hit'];g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
pd=0x548000;rd=lambda a,n:g['read'](a,n,pd);uv=lambda a:int.from_bytes(rd(a,4),'little')
heap=uv(0x7ffdf000+0x18)
report['fault_capture']={'cpu_family':g['read'](0xffdff138,1)[0],'shared_cx8_byte_7ffe0276':rd(0x7ffe0276,1)[0],'lsasrv_policy_flags':hex(uv(0x785b2e28)),'process_heap':hex(heap),'heap_frontend_type':rd(heap+0x586,1)[0],'heap_frontend_pointer':hex(uv(heap+0x580))}
assert report['fault_capture']['shared_cx8_byte_7ffe0276']==0
assert uv(0x785b2e28)&0x20 and rd(heap+0x586,1)==b'\x02'
bp=uv(0x6f938);frames=[]
while 0x6f000<=bp<0x70000:
    nxt=uv(bp);frames.append({'frame':hex(bp),'return':hex(uv(bp+4))})
    if nxt<=bp:break
    bp=nxt
report['recovered_caller_frames']=frames
p=pefile.PE(str(O/'lsasrv.dll'));base=p.OPTIONAL_HEADER.ImageBase;payload=p.get_memory_mapped_image()
md=Cs(CS_ARCH_X86,CS_MODE_32)
report['original_lsasrv_sha256']=sha((O/'lsasrv.dll').read_bytes())
report['disassembly']={}
for label,start,end in [('registry_policy',0x785759a3,0x785759ca),('activate_lfh',0x78552ce4,0x78552d26)]:
    report['disassembly'][label]=[{'va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in md.disasm(payload[start-base:end-base],start)]
tests=[]
for family in [3,4,5]:
 for value in [None,0,1]:
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,(len(payload)+4095)&~4095);u.mem_write(base,payload)
    for a,size in [(0,4096),(0x30000000,0x10000),(0x31000000,0x4000),(0x32000000,4096),(0x7ffe0000,4096),(0xffdff000,4096)]:u.mem_map(a,size)
    put=lambda a,v:u.mem_write(a,struct.pack('<I',v))
    get=lambda a:struct.unpack('<I',u.mem_read(a,4))[0]
    put(0x18,0x31000000);put(0x31000030,0x31001000);put(0x31001018,0x31002000)
    u.mem_write(0xffdff138,bytes([family]));u.mem_write(0x7ffe0276,b'\x00')
    put(0x785b2e28,2);put(0x78541314,0x32000010);put(0x7854122c,0x32000020)
    ebp=0x30008000;put(ebp-0xc,4);put(ebp-4,0);put(ebp-8,0x1234)
    for reg,v in [(UC_X86_REG_EBP,ebp),(UC_X86_REG_ESP,ebp-0x100),(UC_X86_REG_ESI,0x32000000),(UC_X86_REG_EDI,0),(UC_X86_REG_EBX,0)]:u.reg_write(reg,v)
    calls=[]
    def ret(v,n):
        sp=u.reg_read(UC_X86_REG_ESP);ip=get(sp);u.reg_write(UC_X86_REG_EAX,v);u.reg_write(UC_X86_REG_ESP,sp+4+n);u.reg_write(UC_X86_REG_EIP,ip)
    def hook(uc,a,size,user):
        sp=uc.reg_read(UC_X86_REG_ESP)
        if a==0x32000000:
            assert get(sp+4)==0x1234 and get(sp+8)==0x78545c50
            if value is not None:put(get(sp+20),value);put(get(sp+24),4)
            ret(2 if value is None else 0,24)
        elif a==0x32000010:ret(0x7c570000,4)
        elif a==0x32000020:ret(0x32000030,8)
        elif a==0x32000030:
            args=[get(sp+k) for k in [4,8,12,16]]
            assert args[0]==0x31002000 and args[1]==0 and get(args[2])==2 and args[3]==4
            calls.append({'heap':hex(args[0]),'information_class':args[1],'requested_mode':get(args[2]),'length':args[3]});ret(1,16)
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(0x785759a3,0x785759ca,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==0x785759ca
    u.emu_start(0x78552ce4,0x78552d26,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==0x78552d26
    assert bool(calls)==(value==1)
    tests.append({'cpu_family_input':family,'cx8_advertised':False,'registry_value':value,'lfh_requested':bool(calls),'calls':calls,'passed':True})
report['original_branch_execution_tests']=tests
report['test_scope']='Original LSASRV instructions, mocked registry/module lookup and HeapSetInformation APIs; family/CX8 are input data. This is not a complete 486 boot or heap-allocation test.'
report['conclusions']={'selection_cause':'Inherited UseLowFragHeap=1 explicitly requests LFH for LSASS; no CPU/CX8 check in this policy path.','inherited_source_tag':'USP 5.1.2195.24 060712','our_patch_introduced_registry_setting':False,'v11_cx8_emulation_enabled_only_family3':True,'unpatched_486_same_lfh_path':'Would encounter unsupported CX8 if this same path is reached; full-VM 486 boot not performed.','possible_conservative_followup':'For CPUs without CX8, omit or zero UseLowFragHeap before process startup to retain ordinary heap. Do not change an already active heap in place.','live_vm_modified':False}
(O/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ['disassembly','recovered_caller_frames']},indent=2))
