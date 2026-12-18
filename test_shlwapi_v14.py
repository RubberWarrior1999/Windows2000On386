"""Reproduce Setup's SHLWAPI ordinal 342 failure through the new kernel shim."""
from pathlib import Path
import sys,json,random,hashlib
R=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'14'))
sys.argv=[str(R/'test_interlocked_v10.py'),f'--iteration={N}']
g={'__file__':str(R/'test_interlocked_v10.py')}
exec(compile((R/'test_interlocked_v10.py').read_text().split('results=[]')[0],'interlocked-helper','exec'),g)
p=g['pefile'].PE(str(R/'expanded/v14-stage/shlwapi.dll'))
base=p.OPTIONAL_HEADER.ImageBase;g['DLL']=base
entry=next(s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.ordinal==342)
assert entry==0x3b2d1 and p.get_data(0x3b2dd,4)==bytes.fromhex('f00fb111')
dll=p.get_memory_mapped_image();rows=[]
for kernel in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((R/f'installer-v{N}'/(kernel+'.manifest.json')).read_text());payload=(R/f'installer-v{N}'/kernel).read_bytes()
 assert any(x.get('module_name')=='shlwapi.dll' and x['rva']==0x3b2dd and x['bytes']=='f00fb111' for x in m['items'])
 for seed in range(64):
  rng=random.Random(seed);values={r:rng.getrandbits(32) for r in g['REGS']}
  old=[0,1,0xffffffff,0x80000000,0x7fffffff][seed%5];new=rng.getrandbits(32)
  args=[g['DATA'],new,old if seed%2 else old^0x80000000]
  emu=g['run'](m,payload,dll,entry,0x3b2dd,old,args,values,True,False)
  native=g['run'](m,payload,dll,entry,0x3b2dd,old,args,values,False,False)
  assert emu==native,(kernel,seed,emu,native)
  assert emu['registers']['eax']==old and emu['memory']==(new if args[2]==old else old)
  assert emu['registers']['esp']==g['STACK']+16
  assert all(emu['registers'][r]==values[r] for r in ['ebx','ebp','esi','edi'])
 rows.append(dict(kernel=kernel,kernel_sha256=hashlib.sha256(payload).hexdigest(),function='SHLWAPI ordinal 342',fault_address=hex(base+0x3b2dd),cases=64,passed=True))
(R/f'reports/iteration{N}-shlwapi-tests.json').write_text(json.dumps(rows,indent=2));print(json.dumps(rows,indent=2))
