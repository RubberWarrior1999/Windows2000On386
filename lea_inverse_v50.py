"""Default16 inverse LEA low-word theorem and same-size displacement encodings."""
import json,struct
import lea16_address_v50 as b
z=b.z;O=b.O
def main():
    regs=[z.BitVec('source_'+r,32) for r in b.REG32];disp=z.BitVec('any_disp32',32);proofs=[];encodings=[]
    for dst in range(8):
        for rm in range(8):
            ids=b.MATRIX[rm];wide=b.expression(regs,ids,disp,32)
            narrow=b.expression(regs,ids,z.Extract(15,0,disp),16)
            old=z.Concat(z.Extract(31,16,regs[dst]),z.Extract(15,0,wide));new=z.Concat(z.Extract(31,16,regs[dst]),narrow)
            s=z.Solver();s.add(old!=new);assert s.check()==z.unsat
            path=O/'proofs'/('inverse-d%d-r%d.smt2'%(dst,rm));path.write_text(s.to_smt2())
            proofs.append(dict(destination=b.REG16[dst],address_shape=rm,result='UNSAT',all_disp32_values=True,
                high_source_bits_unrestricted=True,query=str(path),sha256=b.d.sha(path.read_bytes())))
            for value in [0,-128,-1,1,127,128,-32768,32767,65535,0xffff0000]:
                native16=[];low=value&65535;signed=low if low<32768 else low-65536
                for mod,width in [(0,0),(1,1),(2,2)]:
                    if mod==0 and (low or rm==6):continue
                    if width==1 and not -128<=signed<=127:continue
                    tail=b'' if not width else bytes([low&255]) if width==1 else struct.pack('<H',low)
                    native16.append(b'\x8d'+bytes([(mod<<6)|(dst<<3)|rm])+tail)
                for length in range(2,8):
                    for wide_raw in b.native32(dst,ids,value,length,prefix=b''):
                        original=b'\x67'+wide_raw
                        for newraw in native16:
                            if len(original)!=len(newraw):continue
                            oi=next(b.d.Cs(b.d.CS_ARCH_X86,b.CS_MODE_16).disasm(original,0));ni=next(b.d.Cs(b.d.CS_ARCH_X86,b.CS_MODE_16).disasm(newraw,0))
                            assert oi.mnemonic==ni.mnemonic=='lea'
                            encodings.append(dict(old=original.hex(),new=newraw.hex(),mode=16,
                                old_asm=oi.op_str,new_asm=ni.op_str,same_size=True,proof_shape=[dst,rm],
                                bytes_recovered=0,production_approved=False))
    (O/'inverse.json').write_text(json.dumps(dict(status='INVERSE_MODULAR_PROOFS_NOT_RUNTIME_ADMISSION',
        proofs=proofs,encodings=encodings,proof_count=len(proofs),same_size_pairs=len(encodings),
        note='Native16 explicit disp8/disp16 fills the original instruction size without NOP or redundant prefix. General disp32 theorem covers low16 truncation; encoding generator uses exact congruent literals.',
        default16_PIT_measured=False,real_V86_descriptor_and_entry_gates_pending=True,ISO_changes=0),indent=2)+'\n')
    print('INVERSE LEA',len(proofs),len(encodings),flush=True)
if __name__=='__main__':main()
