"""Execute exact build8000 serial_read/FIFO code offline, with timers/PIC stubbed.
Synthetic states prove mechanism, not that any particular state occurred live.
"""
from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,unicorn
from unicorn.x86_const import *
exe=R/'emulator52/86Box.exe';blob=exe.read_bytes()
assert hashlib.sha256(blob).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
p=pefile.PE(data=blob,fast_load=True);base=p.OPTIONAL_HEADER.ImageBase
u=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
u.mem_write(base,p.get_memory_mapped_image())
mem=0x10000000;u.mem_map(mem,0x20000);dev=mem+0x1000;fifo=mem+0x2000;sentinel=mem+0x10000;stack=mem+0xf000
stubs={base+x for x in [0x6c4700,0x6c4e40,0x36c3f0]}
def hook(uc,addr,size,data):
 if addr in stubs:
  sp=uc.reg_read(UC_X86_REG_RSP);ret=int.from_bytes(uc.mem_read(sp,8),'little');uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,ret)
u.hook_add(unicorn.UC_HOOK_CODE,hook)
def call(rva,rcx,rdx=0,r8=0):
 u.mem_write(stack,struct.pack('<Q',sentinel));u.reg_write(UC_X86_REG_RSP,stack);u.reg_write(UC_X86_REG_RCX,rcx);u.reg_write(UC_X86_REG_RDX,rdx)
 u.reg_write(UC_X86_REG_R8,r8);u.emu_start(base+rva,sentinel,count=10000)
 assert u.reg_read(UC_X86_REG_RIP)==sentinel
 return u.reg_read(UC_X86_REG_RAX)&255
def init(fifo_on,empty,dlab=False):
 d=bytearray(240);d[0]=0x61;d[6]=0x80 if dlab else 3;d[13]=4;d[16]=int(fifo_on);d[17]=10;d[8]=0x4d
 struct.pack_into('<H',d,24,96);struct.pack_into('<Q',d,32,fifo);struct.pack_into('<Q',d,40,mem+0x3000);struct.pack_into('<d',d,224,833.3333333333);u.mem_write(dev,bytes(d))
 f=bytearray(216);struct.pack_into('<12i',f,0,0,0 if empty else 1,1,16,int(empty),0,0,int(not empty),0,0,0,0)
 struct.pack_into('<Q',f,48,dev);struct.pack_into('<Q',f,56,base+0x36c030);struct.pack_into('<Q',f,80,base+0x36c760);f[152]=0x4d;u.mem_write(fifo,bytes(f))
 tx=bytearray(216);struct.pack_into('<12i',tx,0,0,0,16,16,1,0,0,0,0,0,0,0);u.mem_write(mem+0x3000,bytes(tx))
results=[]
for name,on,empty,dlab in [('normal_fifo_byte',True,False,False),('phantom_ready_empty_fifo',True,True,False),('nonfifo_byte',False,True,False),('dlab_selected',True,False,True)]:
 init(on,empty,dlab);vals=[]
 for _ in range(1000):vals.append(call(0x36c560,0x3f8,dev))
 lsr=call(0x36c560,0x3fd,dev);f=bytes(u.mem_read(fifo,48))
 results.append(dict(scenario=name,reads=1000,first_bytes=vals[:5],lsr=hex(lsr),data_ready=bool(lsr&1),fifo=struct.unpack('<12i',f)))
assert results[0]['data_ready']==False and results[0]['first_bytes'][0]==0x4d
assert results[1]['data_ready']==True and results[1]['first_bytes']==[0]*5
assert results[2]['data_ready']==False
assert results[3]['data_ready']==True and results[3]['first_bytes']==[96]*5
init(True,True);u.mem_write(dev,b'\x60');u.reg_write(UC_X86_REG_RCX,dev)
# Exact timeout callback prefix, before the inlined PIC update.
u.emu_start(base+0x36c110,base+0x36c125,count=20)
assert bytes(u.mem_read(dev,1))==b'\x61'
init(False,True)
call(0x36cba0,0x3fa,1,dev)
after_fcr=bytes(u.mem_read(dev,32));assert after_fcr[16]==1
switch_vals=[call(0x36c560,0x3f8,dev) for _ in range(1000)]
switch_lsr=call(0x36c560,0x3fd,dev)
assert switch_lsr==0x60 and switch_vals[:5]==[0]*5
report=dict(executable_sha256=hashlib.sha256(blob).hexdigest(),serial_read_rva='0x36c560',serial_write_rva='0x36cba0',fifo_read_evt_rva='0x4b4050',timeout_callback_rva='0x36c110',timeout_sets_ready_with_empty_fifo=True,nonfifo_to_fifo_control=dict(reproduces_stale_ready=False,fcr_write=1,reads=1000,lsr=hex(switch_lsr),first_bytes=switch_vals[:5]),synthetic_states_only=True,live_root_cause_not_proven_by_this_test_alone=True,pic_and_timer_functions_stubbed=True,results=results,status='PASS')
(R/'reports/v17-serial-rootcause-20261012/offline-uart-tests.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
