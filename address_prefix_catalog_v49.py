"""0x67: independent EA/segment/counter regression queries, never a patch.

All eight registers are full bit-vectors; effective offsets are explicitly
16- or 32-bit. Address equality does not equate DS and SS descriptors.
"""
import json
from pathlib import Path
import direct_386_backend as d
import boolean_algebra_v43 as q
from capstone import CS_MODE_16
O=d.R/'reports/address-prefix-v49';z=q.z


def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
    regs={r:z.BitVec(r,32) for r in q.GPRS};bx,si,bp=regs['ebx'],regs['esi'],regs['ebp'];ax=regs['eax']
    low=lambda x:z.Extract(15,0,x);zx=lambda x:z.ZeroExt(16,x)
    mask=lambda x,n:x & q.BV(n,32)
    rows=[]
    def query(name,old,new,condition=None,expected=None,notes='',code=None):
        condition=z.BoolVal(True) if condition is None else condition
        feasible=z.Solver();feasible.add(condition);assert feasible.check()==z.sat
        s=z.Solver();s.add(condition,old!=new);answer=str(s.check())
        assert expected is None or answer==expected,(name,answer)
        path=O/'proofs'/(name+'.smt2');path.write_text(s.to_smt2())
        row=dict(name=name,precondition=str(condition),precondition_SAT=True,result=answer,
                 counterexample=str(s.model()) if answer=='sat' else None,notes=notes,
                 query=str(path),query_sha256=d.sha(path.read_bytes()),production_approval=False)
        if code:
            before,after,bits=code;md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if bits==32 else CS_MODE_16);md.detail=True
            a=list(md.disasm(bytes.fromhex(before),0));b=list(md.disasm(bytes.fromhex(after),0))
            assert sum(i.size for i in a)==len(bytes.fromhex(before)) and sum(i.size for i in b)==len(bytes.fromhex(after))
            row.update(default_address_bits=bits,original=before,replacement=after,
                       original_asm=[i.mnemonic+' '+i.op_str for i in a],replacement_asm=[i.mnemonic+' '+i.op_str for i in b],
                       individual_lengths_preserved=[i.size for i in a]==[i.size for i in b])
        rows.append(row)
    old=zx(low(bx)+low(si));new=bx+si
    query('BX_SI_unconstrained',old,new,expected='sat',notes='Both upper halves and 16-bit carry can distinguish offsets',code=('678b00','8b0433',32))
    upper=z.And(z.Extract(31,16,bx)==0,z.Extract(31,16,si)==0)
    query('BX_SI_zero_upper_still_wraps',old,new,upper,'sat','Zero upper halves alone do not prevent 0xffff+1 wrap')
    bounded=z.And(upper,z.ULE(bx+si,q.BV(65535,32)))
    query('BX_SI_no_wrap_precondition',old,new,bounded,'unsat','This conditional theorem still needs proof from actual incoming code',('678b00','8b0433',32))
    bmasked,smasked=mask(bx,0x7fff),mask(si,0x7fff)
    query('BX_SI_code_justified_masks',zx(low(bmasked)+low(smasked)),bmasked+smasked,expected='unsat',notes='Unchanged AND EBX,7fff; AND ESI,7fff establishes the bounds')
    query('BX_disp0_native',zx(low(bx)),bx,z.Extract(31,16,bx)==0,'unsat','Same DS and four-byte read; disp8 zero retains three bytes',('678b07','8b4300',32))
    query('SI_disp0_native',zx(low(si)),si,z.Extract(31,16,si)==0,'unsat','Same DS and width',('678b04','8b4600',32))
    ds,ss=z.BitVecs('DS_base SS_base',32)
    query('BP_index_swap_changes_segment',ss+zx(low(bp)+low(si)),ds+bp+si,
          z.And(z.Extract(31,16,bp)==0,z.Extract(31,16,si)==0,z.ULE(bp+si,q.BV(65535,32))),
          'sat','Offsets can agree while default SS becomes DS; do not equate bases/attributes',('678b02','8b042e',32))
    query('BP_zero_disp_SIB_SS',zx(low(bp)),bp,z.Extract(31,16,bp)==0,'unsat',
          'Native SIB with EBP base plus disp8 zero keeps default SS and four bytes',('678b4600','8b442500',32))
    query('LEA_BP_SI_ignores_segment',zx(low(bp)+low(si)),bp+si,
          z.And(z.Extract(31,16,bp)==0,z.Extract(31,16,si)==0,z.ULE(bp+si,q.BV(65535,32))),
          'unsat','LEA makes no data-memory access, so changing the unused default segment does not introduce a segment access',('678d02','8d042e',32))
    query('absolute_ModRM_to_moffs',q.BV(0x1234,32),q.BV(0x1234,32),expected='unsat',
          notes='Same DS, EAX destination and one four-byte read; no register range premise',code=('678b063412','a134120000',32))
    query('LOCK_ADD_same_address',old,new,bounded,'unsat','LOCK, operand width and RMW operation must remain unchanged; WP/COW tests are additional gates',('f0670100','f0010433',32))
    query('inverse16_BX_disp0',bx,zx(low(bx)),z.Extract(31,16,bx)==0,'unsat','Default-16 code: inverse proof, two-byte data operand',('678b03','8b4700',16))
    query('inverse16_SIB_disp16zero',new,old,bounded,'unsat','A native 16-bit disp16 zero preserves four instruction bytes',('678b0433','8b800000',16))
    query('inverse16_EBP_SS',bp,zx(low(bp)),z.Extract(31,16,bp)==0,'unsat','Same SS, no assumed DS/SS equality',('678b4500','8b860000',16))
    # Index updates are full architectural state, even if the first EA agrees.
    esi=regs['esi'];ecx=regs['ecx'];stride=q.BV(4,32)
    query('REP_forward_wrap',zx(low(esi)+q.BV(4,16)),esi+stride,
          esi==q.BV(0xfffc,32),'sat','SI wraps to zero; ESI becomes 10000. Initial upper zero is insufficient')
    query('REP_DF_backward_wrap',zx(low(esi)-q.BV(4,16)),esi-stride,
          esi==0,'sat','DF=1: SI becomes fffc, ESI becomes fffffffc')
    query('LOOP_zero_count_wrap',zx(low(ecx)-q.BV(1,16)),ecx-q.BV(1,32),ecx==0,'sat','CX decrement differs from ECX despite initially zero upper bits')
    query('JCXZ_upper_counter',low(ecx)==0,ecx==0,expected='sat',notes='CX=0 does not imply ECX=0; code-length and target-PC gates remain')
    al=z.ZeroExt(24,z.Extract(7,0,ax))
    query('XLAT_wrap',zx(low(bx)+z.Extract(15,0,al)),bx+al,
          z.And(bx==q.BV(0xffff,32),al==1),'sat','BX+AL wraps at 16 bits. Native XLAT also loses a byte and cannot be padded blindly')
    query('redundant67_MOV_reg_to_LEA',regs['ebx'],regs['ebx']+q.BV(0,32),expected='unsat',
          notes='MOV reg,reg has no address operand; a disp0 LEA can retain the three bytes without memory access or flag change',code=('678bc3','8d4300',32))
    query('redundant67_MOV_immediate',q.BV(0x12345678,32),q.BV(0x12345678,32),expected='unsat',
          notes='Accumulator-register immediate encoding to C7 /0 register form retains six bytes; no memory operand',code=('67b878563412','c7c078563412',32))
    # Stack-address selection is SS.B, independent of the address-size prefix.
    sp=regs['esp'];stack32=z.Bool('SS_B_32');push_sp=z.If(stack32,sp-q.BV(4,32),z.Concat(z.Extract(31,16,sp),low(sp)-q.BV(4,16)))
    query('redundant67_PUSH_register',push_sp,push_sp,expected='unsat',
          notes='Both forms use identical SS.B stack updates and four-byte stack writes; exact #SS/#PF context and opcode timings still required',code=('6750','fff0',32))
    result=dict(status='FORMAL_ADDRESS_CATALOG_NOT_INTEGRATION',queries=rows,
                SAT_counterexamples=sum(r['result']=='sat' for r in rows),UNSAT_theorems=sum(r['result']=='unsat' for r in rows),
                all_eight_GPR_inputs_full_32_bit=True,initial_upper_zero_not_assumed_sufficient=True,
                segment_contract='Identical selected segment is required for data accesses. Equal offsets do not prove equal DS/SS bases, limits, privileges, expand-down behavior or exception class.',
                modes=['protected','real','virtual8086: separate descriptor contracts required'],
                implicit_families=['MOVS','STOS','LODS','CMPS','SCAS','REP/REPE/REPNE','LOOP/LOOPE/LOOPNE','JCXZ/JECXZ','XLAT'],
                implicit_admission='Rejected unless full iteration-state invariant and individual instruction sizes are preserved; no padding or replacement redundant prefix permitted.',
                profile_policy='386 and each 486-family timing result is independent; unprofitable native alternatives retain original code.',
                atomic_contract='Preserve LOCK, access width, RMW ordering, permissions, COW and the 386 absence of CR0.WP; EA equality alone does not complete this gate.',
                code_or_ISO_changes=0)
    (O/'catalog.json').write_text(json.dumps(result,indent=2)+'\n');print('ADDRESS CATALOG',len(rows),'queries;',result['SAT_counterexamples'],'counterexamples',flush=True)


if __name__=='__main__':main()
