"""Real-byte endpoint and read-only-fault observations; not a Windows #PF proof."""
import unittest
from portable_arithmetic_proofs_v56 import dependency
U=dependency('unicorn');X=__import__('unicorn.x86_const',fromlist=['*'])
REGS=['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']
def execute(code,*,readonly=False,entry_eax=7,flags=0x202):
    vm=U.Uc(U.UC_ARCH_X86,U.UC_MODE_32);vm.mem_map(0x1000,4096);vm.mem_write(0x1000,bytes.fromhex(code));vm.mem_map(0x2000,4096);vm.mem_write(0x2000,(7).to_bytes(4,'little'));vm.mem_map(0x3000,4096)
    initial=dict(EAX=entry_eax,ECX=0x2000,EDX=20,EBX=17,ESP=0x3800,EBP=18,ESI=19,EDI=21)
    for name,value in initial.items():vm.reg_write(getattr(X,'UC_X86_REG_'+name),value)
    vm.reg_write(X.UC_X86_REG_EFLAGS,flags);fault=[]
    def failed(uc,access,address,size,value,unused):
        fault.append(dict(address=address,size=size,PC=uc.reg_read(X.UC_X86_REG_EIP),EAX=uc.reg_read(X.UC_X86_REG_EAX)));return False
    vm.hook_add(U.UC_HOOK_MEM_WRITE_PROT,failed)
    if readonly:vm.mem_protect(0x2000,4096,U.UC_PROT_READ)
    try:vm.emu_start(0x1000,0x1000+len(bytes.fromhex(code)),count=100)
    except U.UcError:
        if not readonly or not fault:raise
    return dict(regs={r:vm.reg_read(getattr(X,'UC_X86_REG_'+r)) for r in REGS},flags=vm.reg_read(X.UC_X86_REG_EFLAGS),memory=bytes(vm.mem_read(0x2000,4)).hex(),fault=fault)
ORIGINAL='0fb11175fb';DIRECT='89d0870139c0';CLI_MOV='9cfa8b0189119d39c0';FIVE_BYTE='92870139c0'
class Tests(unittest.TestCase):
    def test_successful_original_and_native_XCHG(self):
        for eax in [0,7,20,0xffffffff]:
            for flags in [2,0x202,0x246,0xad7]:self.assertEqual(execute(ORIGINAL,entry_eax=eax,flags=flags),execute(DIRECT,entry_eax=eax,flags=flags))
    def test_CLI_MOV_same_endpoint_only_without_interleaving(self):
        for flags in [2,0x202,0x246]:self.assertEqual(execute(ORIGINAL,flags=flags),execute(CLI_MOV,flags=flags))
    def test_EAX_visible_at_XCHG_fault(self):
        a,b=execute(ORIGINAL,readonly=True),execute(DIRECT,readonly=True);self.assertEqual(a['fault'][0]['address'],b['fault'][0]['address']);self.assertEqual(a['fault'][0]['EAX'],7);self.assertEqual(b['fault'][0]['EAX'],20);self.assertEqual(a['memory'],b['memory'])
    def test_bare_CLI_changes_IF(self):
        b=execute('fa8b01891139c0');self.assertEqual(b['flags']&0x200,0);self.assertEqual(execute(ORIGINAL)['flags']&0x200,0x200)
    def test_five_byte_requires_EDX_contract_at_normal_exit(self):
        for eax in [0,7,20,0xffffffff]:
            for flags in [2,0x202,0x246,0xad7]:
                a,b=execute(ORIGINAL,entry_eax=eax,flags=flags),execute(FIVE_BYTE,entry_eax=eax,flags=flags)
                self.assertEqual(a['regs'].pop('EDX'),20);self.assertEqual(b['regs'].pop('EDX'),eax)
                self.assertEqual(a,b)
    def test_five_byte_equal_entry_operands_preserve_all_final_registers(self):
        for flags in [2,0x202,0x246,0xad7]:
            self.assertEqual(execute(ORIGINAL,entry_eax=20,flags=flags),execute(FIVE_BYTE,entry_eax=20,flags=flags))
    def test_five_byte_swap_is_observable_at_memory_fault(self):
        a,b=execute(ORIGINAL,readonly=True),execute(FIVE_BYTE,readonly=True)
        self.assertEqual(a['fault'][0]['address'],b['fault'][0]['address']);self.assertEqual(a['memory'],b['memory'])
        self.assertEqual((a['fault'][0]['EAX'],a['regs']['EDX']),(7,20))
        self.assertEqual((b['fault'][0]['EAX'],b['regs']['EDX']),(20,7))
if __name__=='__main__':unittest.main()
