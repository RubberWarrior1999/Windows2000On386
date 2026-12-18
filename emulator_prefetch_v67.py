"""Exact5.2 binary binding of the interpreter prefetch gate; read-only."""
import functools
import struct
from v67_common import R,sha
from portable_arithmetic_proofs_v56 import dependency
from run_original_boot_v66 import probe

EXE=R.parent/'nt4-386-audit/emulator52/86Box.exe'
EXPECTED='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'


@functools.lru_cache(None)
def binding():
    assert sha(EXE)==EXPECTED
    pe=dependency('pefile').PE(str(EXE),fast_load=True)
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    gate=0xd7daa;code=pe.get_data(gate,13);ins=list(md.disasm(code,gate))
    assert [i.mnemonic for i in ins]==['mov','mov','test','jne']
    assert ins[0].operands[0].reg==cs.x86.X86_REG_RAX
    mem=ins[0].operands[1];assert mem.type==cs.x86.X86_OP_MEM and mem.mem.base==cs.x86.X86_REG_RIP
    assert ins[1].op_str=='eax, dword ptr [rax]' and ins[2].op_str=='eax, eax'
    assert ins[3].operands[0].imm==0xd7dd0
    slot=ins[0].address+ins[0].size+mem.mem.disp
    target=pe.get_qword_at_rva(slot)-pe.OPTIONAL_HEADER.ImageBase
    assert 0<=target and target+4<=pe.OPTIONAL_HEADER.SizeOfImage
    tail=pe.get_data(0xd7dd0,0x35);body=list(md.disasm(tail,0xd7dd0))
    assert any(i.mnemonic=='mov' and i.op_str=='ecx, 6' for i in body)
    assert any(i.mnemonic=='mov' and i.op_str=='edx, 2' for i in body)
    assert any(i.mnemonic=='mov' and i.op_str=='dword ptr [rsp + 0x38], 1' for i in body)
    calls=[i for i in body if i.mnemonic=='call'];assert len(calls)==1 and calls[0].operands[0].imm==0x10e060
    source=R.parent/'86box-ezra-local/source/src/cpu'
    return dict(exe_SHA256=EXPECTED,gate_RVA=gate,gate_bytes=code.hex(),pointer_slot_RVA=slot,
                global_RVA=target,width=4,call_block_RVA=0xd7dd0,call_block_bytes=tail.hex(),
                prefetch_run_RVA=0x10e060,source_macro_SHA256=sha(source/'386.c'),
                source_control_read_SHA256=sha(source/'x86_ops_mov_ctrl.h'),
                binding='MOV-from-CR3 interpreter handler, six-cycle/two-byte PREFETCH_RUN with ea32=1; validated gate load/test and full call block',
                scope='Interpreter model parameter, not retired/emulated cycles or physical clock certification')


def read(handle,base):
    b=binding()
    assert probe.read(handle,base+b['gate_RVA'],len(bytes.fromhex(b['gate_bytes']))).hex()==b['gate_bytes']
    assert probe.read(handle,base+b['call_block_RVA'],len(bytes.fromhex(b['call_block_bytes']))).hex()==b['call_block_bytes']
    pointer=struct.unpack('<Q',probe.read(handle,base+b['pointer_slot_RVA'],8))[0]
    assert pointer==base+b['global_RVA'],'Relocated pointer does not match pinned binding'
    raw=probe.read(handle,pointer,4);value=struct.unpack('<i',raw)[0]
    assert 0<=value<=1000
    return dict(value=value,raw_hex=raw.hex(),global_RVA=b['global_RVA'],code_and_relocation_verified=True,
                source='Pinned interpreter prefetch gate, coherent with this checkpoint',memory_written=False)
