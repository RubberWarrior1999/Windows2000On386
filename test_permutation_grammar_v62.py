"""Decode every register encoding in both execution modes before synthesis."""
import itertools,sys
from active_helpers_v58 import R,dependency,sha
from contracts_v61 import put
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
import permutation_grammar as P

def main():
    cs=dependency('capstone');count=0
    for mode in [16,32]:
        decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_16 if mode==16 else cs.CS_MODE_32);decoder.detail=True
        for width,regs in P.REGISTERS.items():
            for a,b in itertools.permutations(regs,2):
                for op in ['mov','xchg']:
                    for encoding in P.encodings(op,a,b,mode):
                        raw=bytes.fromhex(encoding['hex']);ins=list(decoder.disasm(raw,0));assert len(ins)==1 and ins[0].size==len(raw) and ins[0].mnemonic==op
                        operands=[ins[0].reg_name(o.reg) for o in ins[0].operands];assert operands==[a,b] if op=='mov' else set(operands)=={a,b}
                        assert all(o.size*8==width and o.type==cs.x86.X86_OP_REG for o in ins[0].operands)
                        assert not encoding['memory_access'] and not encoding['implicit_LOCK'];count+=1
    put('DXTMSFT/register-grammar-v62.json',dict(decoded_encodings=count,passed=True,modes=[16,32],widths=[8,16,32],grammar_sha256=sha(open(P.__file__,'rb').read()),scope='Encoding/operand validation only; timing and contextual integration remain local. USE16 not timed by USE32 measurements.',integration_certificate=None))
    print('Portable MOV/XCHG encodings PASS:',count,flush=True)

if __name__=='__main__':main()
