"""Run exact SFC policy/SHA bytes offline; Win32 APIs are explicit test doubles."""
from pathlib import Path
import sys,json,struct,hashlib,uuid
R=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'18'))
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
from build_sfc_policy_v18 import sha_assembly,assemble,INITIAL,K
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

def put(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')

def sha_vectors():
 code=assemble(sha_assembly(),0x100000);rows=[]
 for message in [b'',b'abc',bytes(range(55)),bytes(range(56)),bytes(range(63)),bytes(range(64)),bytes(range(65)),b'abc'*1000]:
  u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
  for a,n in [(0x100000,4096),(0x200000,0x10000),(0x300000,4096)]:u.mem_map(a,n)
  u.mem_write(0x100000,code);u.mem_write(0x300000,struct.pack('<8I',*INITIAL));u.mem_write(0x300100,struct.pack('<64I',*K))
  padded=message+b'\x80'+bytes((55-len(message))%64)+struct.pack('>Q',len(message)*8)
  for i in range(0,len(padded),64):
   u.mem_write(0x300300,padded[i:i+64]);u.mem_write(0x208000,struct.pack('<4I',0x100f00,0x300000,0x300300,0x300100));u.reg_write(UC_X86_REG_ESP,0x208000)
   u.emu_start(0x100000,0x100f00,count=100000)
  digest=b''.join(get(u,0x300000+4*i).to_bytes(4,'big') for i in range(8))
  assert digest==hashlib.sha256(message).digest(),(len(message),digest.hex(),hashlib.sha256(message).hexdigest())
  rows.append(dict(bytes=len(message),passed=True))
 return rows

manifest=json.loads((R/f'installer-v{N}/sfc-policy.json').read_text());raw=(R/f'installer-v{N}/sfc.dll').read_bytes()
assert hashlib.sha256(raw).hexdigest()==manifest['output_sha256']
sha_tests=sha_vectors();rows=[]
print('SHA-256 native-byte vectors PASS',flush=True)

def trial(name,content,base=0x76980000,mode=None,catalog=False):
 p=pefile.PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image()
 u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
 for a,n in [(base,(len(image)+4095)&~4095),(0x70000000,0x10000),(0x60000000,0x10000),(0x50000000,0x1000)]:u.mem_map(a,n)
 u.mem_write(base,image);api_names=['WinVerifyTrust','CreateFileW','GetFileSize','ReadFile','CloseHandle'];state=dict(cursor=0,calls=[],closed=0)
 def api(cpu,address,size,_):
  api_name=api_names[(address-0x50000000)//0x10];esp=cpu.reg_read(UC_X86_REG_ESP);argc={'WinVerifyTrust':3,'CreateFileW':7,'GetFileSize':2,'ReadFile':5,'CloseHandle':1}[api_name]
  args=[get(cpu,esp+4+4*i) for i in range(argc)];result=1;state['calls'].append(api_name)
  if api_name=='WinVerifyTrust':result=0 if mode=='native_success' else 0x800b0100
  if api_name=='CreateFileW':
   assert args[1]==0x80000000 and args[2]==1 and args[4]==3
   result=0xffffffff if mode=='open_failure' else 0x4444
  if api_name=='GetFileSize':
   put(cpu,args[1],0);result=len(content)+(1 if mode=='wrong_size' else 0)
  if api_name=='ReadFile':
   if mode=='read_failure':result=0
   else:
    chunk=content[state['cursor']:state['cursor']+args[2]]
    if mode=='short_read':chunk=chunk[:-1]
    cpu.mem_write(args[1],bytes(chunk));put(cpu,args[3],len(chunk));state['cursor']+=len(chunk)
  if api_name=='CloseHandle':state['closed']+=1
  ret=get(cpu,esp);cpu.reg_write(UC_X86_REG_EAX,result);cpu.reg_write(UC_X86_REG_ESP,esp+4+4*argc);cpu.reg_write(UC_X86_REG_EIP,ret)
 for i,n in enumerate(api_names):
  at=0x50000000+16*i;put(u,base+manifest['apis'][n],at);u.hook_add(UC_HOOK_CODE,api,begin=at,end=at)
 path=('D:\\WINNT.1\\system32\\'+name).encode('utf-16le')+b'\0\0';u.mem_write(0x60002000,path)
 u.mem_write(0x60003000,uuid.UUID('f750e6c3-38ee-11d1-85e5-00c04fc295ee').bytes_le)
 if mode=='wrong_action':put(u,0x60003000,0)
 put(u,0x60000000,44);put(u,0x60000000+20,2 if catalog else 1);put(u,0x60000000+24,0x60001000)
 put(u,0x60001000,36 if catalog else 16);put(u,0x60001000+(16 if catalog else 4),0x60002000)
 esp=0x70008000;u.mem_write(esp,struct.pack('<4I',0x50000f00,0,0x60003000,0x60000000));u.reg_write(UC_X86_REG_ESP,esp)
 for reg,value in [(UC_X86_REG_EBX,0x12345678),(UC_X86_REG_ESI,0x87654321),(UC_X86_REG_EDI,0xaabbccdd),(UC_X86_REG_EBP,0x13572468)]:u.reg_write(reg,value)
 u.emu_start(base+manifest['policy_rva'],0x50000f00,count=2_000_000_000)
 result=u.reg_read(UC_X86_REG_EAX)
 assert u.reg_read(UC_X86_REG_EIP)==0x50000f00 and u.reg_read(UC_X86_REG_ESP)==esp+16
 assert [u.reg_read(x) for x in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]]==[0x12345678,0x87654321,0xaabbccdd,0x13572468]
 expected=0 if mode=='native_success' or mode is None else 0x800b0100
 assert result==expected,(name,mode,hex(result),state)
 if 'CreateFileW' in state['calls'] and mode!='open_failure':assert state['closed']==1
 row=dict(name=name,mode=mode or 'whitelist_accept',load_base=hex(base),catalog=catalog,passed=True,bytes_read=state['cursor']);rows.append(row)
 print(json.dumps(row),flush=True)
 (R/f'reports/iteration{N}-sfc-policy-test-progress.json').write_text(json.dumps(rows,indent=2))

for entry in manifest['entries']:
 content=raw if entry['name']=='sfc.dll' else Path(entry['path']).read_bytes()
 trial(entry['name'],content,catalog=entry['name']=='ntoskrnl.exe')
lsasrv=Path(next(e['path'] for e in manifest['entries'] if e['name']=='lsasrv.dll')).read_bytes()
trial('LSASRV.DLL',lsasrv,base=0x60000)
trial('sfc.dll',raw,base=0x65000000,catalog=True)
for mode in ['wrong_size','open_failure','short_read','read_failure','wrong_action','native_success']:
 trial('lsasrv.dll',lsasrv,mode=mode)
changed=bytearray(lsasrv);changed[1024]^=1;trial('lsasrv.dll',changed,mode='tampered_file')
trial('lsasrv.dllx',lsasrv,mode='wrong_name')
changed=bytearray(raw);changed[manifest['entries'][-1]['normalization']['embedded_digest_offset']]^=1
trial('sfc.dll',changed,mode='tampered_self_hash')
report=dict(status='PASS',sfc_sha256=manifest['output_sha256'],sha_vectors=sha_tests,cases=len(rows),results=rows,
            exact_machine_code_tested=True,win32_apis_modeled=True,guest_native_trust_tested=False,
            scope='Offline execution on Unicorn 486 model; actual Win32 file/trust APIs and loader not tested here.')
(R/f'reports/iteration{N}-sfc-policy-tests.json').write_text(json.dumps(report,indent=2))
print('SFC compatibility policy tests PASS',flush=True)
