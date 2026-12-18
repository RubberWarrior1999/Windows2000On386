"""Prepare bounded PnP registry/media integration and exact driver validation."""
from pathlib import Path
import sys,json,re,hashlib,struct,subprocess,collections
R=Path(__file__).resolve().parent;W=R/'installer-v21'
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
import capstone,pefile
def sha(b):return hashlib.sha256(b).hexdigest()
source=R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img'
fs=FAT16(source);raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');fs.close()
assert struct.unpack_from('<I',raw,4)[0]==struct.unpack_from('<I',raw,8)[0], 'Dirty hive needs log recovery'
(W/'SYSTEM.before').write_bytes(raw);(W/'SYSTEM.patched').write_bytes(raw)
hdc=(W/'installed-MSHDC.INF').read_text(encoding='cp1252')
ideclass='{4D36E96A-E325-11CE-BFC1-08002BE10318}';mouseclass='{4D36E96F-E325-11CE-BFC1-08002BE10318}'
mappings={'pci#cc_0101':('pciide',ideclass),'primary_ide_channel':('atapi',ideclass),'secondary_ide_channel':('atapi',ideclass),'*pnp0600':('atapi',ideclass),'*pnp0f02':('inport',mouseclass),'*pnp0f0d':('inport',mouseclass)}
# Only IDs explicitly associated with these drivers by the installed Microsoft INF.
for line in hdc.splitlines():
 if line.lstrip().startswith(';'):continue
 m=re.search(r'=\s*(intelide_Inst|pciide_Inst)\s*,\s*(PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})\b',line,re.I)
 if m:mappings[m[2].lower().replace('\\','#')]=(m[1].split('_')[0].lower(),ideclass)
assert mappings['pci#ven_8086&dev_7111'][0]=='intelide'
assert mappings['pci#ven_1106&dev_0571'][0]=='pciide'
services={
 'pciide':dict(Start=0,Type=1,ErrorControl=1,Group='System Bus Extender',Tag=3,ImagePath='system32\\DRIVERS\\pciide.sys'),
 'intelide':dict(Start=0,Type=1,ErrorControl=1,Group='System Bus Extender',Tag=4,ImagePath='system32\\DRIVERS\\intelide.sys'),
 'inport':dict(Start=1,Type=1,ErrorControl=1,Group='Pointer Port',Tag=2,ImagePath='system32\\DRIVERS\\inport.sys',DisplayName='InPort Adapter Mouse Driver')}
base=[]
for service,values in services.items():
 for name,value in values.items():base.append(dict(key='Services\\'+service,name=name,type=4 if isinstance(value,int) else 1,value=value))
base.append(dict(key='Services\\inport\\Parameters',name='PointerDeviceBaseName',type=1,value='PointerPort'))
for ident,(service,cls) in mappings.items():
 for name,value in [('Service',service),('ClassGUID',cls)]:base.append(dict(key='Control\\CriticalDeviceDatabase\\'+ident,name=name,type=1,value=value))
changes=[dict(x,key=f'ControlSet{cs:03d}\\'+x['key']) for cs in (1,2) for x in base]
# Associate only the existing detected InPort IDs; do not invent resource descriptors.
h=Hive(raw)
def walk(off,path):
 yield off,path
 at=h.cell(off)
 if h.u32(at+0x14):
  for child in h.index(h.u32(at+0x1c)):yield from walk(child,path+'\\'+h.name(child))
for cs in (1,2):
 root=f'ControlSet{cs:03d}\\Enum\\Root'
 for off,key in walk(h.key(root),root):
  vals=h.values(off)
  if vals.get('HardwareID',{}).get('value','').lower() in ('*pnp0f02','*pnp0f0d'):
   for name,value,t in [('Service','inport',1),('ClassGUID',mouseclass,1),('ConfigFlags',0,4)]:changes.append(dict(key=key,name=name,type=t,value=value))
plan=dict(source=str(source),source_system_sha256=sha(raw),services=services,hardware_mappings=mappings,changes=changes,native_pnp_selection=True,no_kernel_change=True,guest_tested=False)
(W/'registry-plan.json').write_text(json.dumps(plan,indent=2)+'\n')
# Initial setup hive: preserve all original lines except the two disabled starts.
hivesys=(W/'HIVESYS.INF').read_bytes().decode('cp1252')
for service in ('PCIIde','IntelIde'):
 pat=r'(?im)^(HKLM,"SYSTEM\\CurrentControlSet\\Services\\'+service+r'","Start",0x00010003,)4\s*$'
 hivesys,count=re.subn(pat,lambda m:m[1]+'0',hivesys);assert count==1
extra=[]
for x in base:
 # Overwrite complete service configuration regardless of setup's selection on the first board.
 val=str(x['value']) if x['type']==4 else '"'+x['value']+'"'
 flag='0x00010001' if x['type']==4 else '0x00000000'
 extra.append(f'HKLM,"SYSTEM\\CurrentControlSet\\{x["key"]}","{x["name"]}",{flag},{val}')
end=re.search(r'(?m)^\[',hivesys[hivesys.index('[AddReg]')+len('[AddReg]'):])
start=hivesys.index('[AddReg]')+len('[AddReg]')
pos=start+end.start() if end else len(hivesys)
hivesys=hivesys[:pos]+'\r\n; v21: native PnP storage/input availability, ISA retained.\r\n'+'\r\n'.join(extra)+'\r\n\r\n'+hivesys[pos:]
(W/'HIVESYS.patched.INF').write_bytes(hivesys.encode('cp1252'))
txt=(W/'TXTSETUP.SIF').read_bytes().decode('cp1252')
for name,line in [('intelide','intelide.sys = 2,,,,,,2_,4,0,0'),('pciide','pciide.sys = 2,,,,,,2_,4,0,0'),('inport','inport.sys = 1,,,,,,3_,4,0,0')]:
 txt,count=re.subn(r'(?im)^'+name+r'\.sys\s*=.*$',line,txt);assert count==1
# Add explicit input matching without changing bootloader/kernel selection.
at=txt.index('[HardwareIdsDatabase]')+len('[HardwareIdsDatabase]')
txt=txt[:at]+'\r\n*PNP0F02 = "inport",'+mouseclass+'\r\n*PNP0F0D = "inport",'+mouseclass+txt[at:]
(W/'TXTSETUP.patched.SIF').write_bytes(txt.encode('cp1252'))
dos=(W/'DOSNET.INF').read_bytes().decode('cp1252')
assert not re.search(r'(?im)^d1,inport\.sys\s*$',dos)
at=dos.index('[Files]')+len('[Files]');dos=dos[:at]+'\r\nd1,inport.sys'+dos[at:]
(W/'DOSNET.patched.INF').write_bytes(dos.encode('cp1252'))
# Prove the audit's three opcode candidates begin inside other instructions.
sources={'inport.sys':R/'reports/driver-audit-20261010T0940/binaries/7438ede6de500c95-inport.sys','intelide.sys':W/'expanded/intelide.sys','pciide.sys':W/'expanded/pciide.sys'}
expected={'inport.sys':'7438ede6de500c95de8abc0f49d6ea300d1b2608fe8128260b33d930f4c98a71','intelide.sys':'ae178efd4d389c662b80593f1ebd18efd04685149aa7ffc3a6f2b97245287325','pciide.sys':'e75c617b7e4104cbb8e36b67a533e7d08b844b8fe393d63f6b1d48a3aa5c49f0'}
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);evidence=[]
for name,block,site in [('inport.sys',0x180b,0x180d),('intelide.sys',0x977,0x97d),('intelide.sys',0x9af,0x9cd)]:
 pe=pefile.PE(str(sources[name]));ins=list(cs.disasm(pe.get_data(block,0x60),block))
 enclosing=next(x for x in ins if x.address<site<x.address+x.size)
 evidence.append(dict(module=name,candidate_rva=hex(site),instruction_rva=hex(enclosing.address),instruction=enclosing.mnemonic+' '+enclosing.op_str,bytes=enclosing.bytes.hex(),candidate_inside_operand=True))
for name,path in sources.items():
 assert sha(path.read_bytes())==expected[name]
 (W/name).write_bytes(path.read_bytes())
(W/'driver-validation.json').write_text(json.dumps(dict(hashes=expected,opcode_candidates=evidence,new_shim_sites_required=False,scope='Exact previously audited binaries; opcode candidates are instruction operands, not executable 486/P6 operations. Runtime not tested.'),indent=2)+'\n')
print(json.dumps({'plan':str(W/'registry-plan.json'),'changes':len(changes),'hardware_ids':len(mappings),'driver_validation':evidence},indent=2))
