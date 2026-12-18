"""Verify and persist the specific v2 failure evidence."""
from pathlib import Path
import sys,struct,json,hashlib,datetime,collections
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
D=R/'reports/v2-stop-30516'
ram=(D/'guest-ram.bin').read_bytes()
early=(R/'reports/v2-live-30516/guest-ram.bin').read_bytes()
capture=json.loads((D/'capture.json').read_text())
watch=json.loads((R/'reports/v2-transition-30516/watch.json').read_text())
kernel=(R/'installer-v2/ntkrnlmp.exe').read_bytes();p=pefile.PE(data=kernel)
assert hashlib.sha256(kernel).hexdigest()=='57333f53e7afd5e3ad42d9318d5f4d57c05840b49571e6a8baef128a814731c4'
gate=p.get_data(0x15742a,21)
assert gate.hex()=='807e1803eb0f53535368860300006a5de8974dedff'
assert early[0x55742a:0x55742a+21]==ram[0x55742a:0x55742a+21]==gate
assert ram[0x852138]==3
assert struct.unpack_from('<I',ram,0x4782dc)[0]==0x200
first=struct.unpack_from('<5I',ram,0x475994)
second=struct.unpack_from('<5I',ram,0x475a80)
assert first==(0xc000001d,0,0,0x804dc69b,0)
assert second==(0xc000001d,0,0,0x8042c57d,0)
assert p.get_data(0xdc69b,4)==p.get_data(0x2c57d,4)==bytes.fromhex('f00fc101')
assert early[0x4dc69b:0x4dc69f]==early[0x42c57d:0x42c581]==bytes.fromhex('f00fc101')
bugcheck=struct.unpack_from('<6I',ram,0x475ecc)
assert bugcheck==(0x8042bdf5,0x78,0,0,0,0)
assert struct.unpack_from('<I',ram,0x475ee4)[0]==0x805577e1
assert p.get_data(0x1577da,7).hex()=='6a78e80546edff'
assert capture['stable_two_reads'] and all(x['pc']=='0x23' for x in capture['samples'])
assert watch['top_pcs']==[['0x23',watch['samples']]]
assert {x['abrt'] for x in watch['abort_samples']}=={14}
report={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pid':30516,
 'vm':'vm/windows2000-386-v2','screen_observed':'Setup is starting Windows 2000',
 'source_kernel_sha256':hashlib.sha256(kernel).hexdigest(),'cpu_type':3,
 'kernel_gate_live_bytes':gate.hex(),'kernel_features_after_gate':'0x200',
 'gate_bypass_verified':True,
 'initial_exception_record':{'virtual':'0x80475994','physical':'0x475994',
  'code':'0xc000001d','address':'0x804dc69b','flags':0,'number_parameters':0},
 'initial_instruction':{'va':'0x804dc69b','rva':'0xdc69b','file_offset':hex(p.get_offset_from_rva(0xdc69b)),
  'bytes':'f0 0f c1 01','asm':'lock xadd dword ptr [ecx], eax','present_in_early_ram':True},
 'phase0_bugcheck':{'code':'0x78','stack_physical':'0x475ecc',
  'ke_bugcheck_ex_return':'0x8042bdf5','ke_bugcheck_return':'0x805577e1'},
 'secondary_instruction':{'va':'0x8042c57d','rva':'0x2c57d',
  'file_offset':hex(p.get_offset_from_rva(0x2c57d)),
  'bytes':'f0 0f c1 01','asm':'lock xadd dword ptr [ecx], eax','function':'KeBugCheckEx',
  'exception_record_physical':'0x475a80','exception_code':'0xc000001d'},
 'final_cpu':capture['samples'][-1],'watch_seconds':watch['seconds'],'watch_samples':watch['samples'],
 'page_fault_abort_samples':len(watch['abort_samples']),
 'final_ram_sha256':capture['sha256'],'stable_ram':True,
 'diagnostic_memory_read_only':True,'vm_restarted_during_diagnosis':False,
 'limitation':'Exception order reconstructed from saved RAM, source call sites and nested crash records; sampling began after the first exception, not an instruction-by-instruction trace.',
 'next_step':'Adapt the NT4 386 #UD instruction support to the exact Windows 2000 layout, first covering XADD in startup and bugcheck paths; preserve registers, flags and native operand faults. A static UP-only replacement is a smaller diagnostic alternative.'}
(R/'reports/iteration2-diagnosis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
vm=json.loads((R/'reports/iteration2-vm.json').read_text())
vm.update({'boot_observed':True,'visible_window_verified':True,'pid':30516,
 'last_screen':'Setup is starting Windows 2000','kernel_gate_bypass_verified':True,
 'last_diagnosis':'LOCK XADD illegal instruction in startup and KeBugCheckEx; recursive failure ends in page-fault loop at EIP 0x23',
 'diagnosis_report':str(R/'reports/iteration2-diagnosis.json'),'installation_completed':False})
(R/'reports/iteration2-vm.json').write_text(json.dumps(vm,indent=2),encoding='utf-8')
print(json.dumps(report,indent=2))
