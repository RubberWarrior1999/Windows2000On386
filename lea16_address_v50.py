"""Unconditional low-16 LEA proofs; high source bits need not be zero.

Generates native ModR/M/SIB encodings without padding. Displacements are proved
symbolically for their complete bit domains, including negative encodings.
"""
import gzip
import json
import struct
from pathlib import Path
import direct_386_backend as d
import boolean_algebra_v43 as q
from capstone import CS_MODE_16
O=d.R/'reports/lea16-address-v50';z=q.z
REG32=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
REG16=['ax','cx','dx','bx','sp','bp','si','di']
MATRIX={0:(3,6),1:(3,7),2:(5,6),3:(5,7),4:(6,),5:(7,),6:(5,),7:(3,)}


def expression(regs,ids,disp,bits):
    value=q.BV(0,bits)
    for i in ids:value+=regs[i] if bits==32 else z.Extract(15,0,regs[i])
    if disp is not None:
        value+=z.SignExt(bits-disp.size(),disp) if disp.size()<bits else disp
    return value


def native32(dst,ids,disp,desired_length,prefix=b'\x66'):
    answer=[];value=disp&0xffff
    signed=value if value<0x8000 else value-0x10000
    for order in ([ids,ids[::-1]] if len(ids)==2 else [ids]):
        if len(order)==0:
            options=[(5,None)]
        elif len(order)==1:
            options=[(order[0],None),(4,0x20|order[0])]
        else:options=[(4,(order[1]<<3)|order[0])]
        for rm,sib in options:
            for mod,size in [(0,0),(1,1),(2,4)]:
                base=order[0] if order else None
                if not order and (mod!=0 or size!=0):continue
                if mod==0 and base==5:continue
                if mod==0 and order and value:continue
                if size==1 and not -128<=signed<=127:continue
                displacement=(struct.pack('<I',value) if not order else b'' if size==0 else bytes([signed&255]) if size==1 else struct.pack('<I',signed&0xffffffff))
                blob=prefix+b'\x8d'+bytes([(mod<<6)|(dst<<3)|rm])+(bytes([sib]) if sib is not None else b'')+displacement
                if len(blob)==desired_length and blob not in answer:answer.append(blob)
    return answer


def mapped_ea(i,regs):
    m=i.operands[1].mem;value=q.BV(m.disp,32)
    for reg,scale in [(m.base,1),(m.index,m.scale)]:
        if reg:value+=regs[REG32.index(i.reg_name(reg))]*scale
    return value


def generate():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
    regs=[z.BitVec('input_'+r,32) for r in REG32];rows=[];proofs=[]
    for dst in range(8):
        for mod in [0,1,2]:
            for rm in range(8):
                absolute=mod==0 and rm==6;ids=() if absolute else MATRIX[rm]
                width=16 if absolute or mod==2 else 8 if mod==1 else 0
                disp=z.BitVec('disp%d'%width,width) if width else None
                oldEA=expression(regs,ids,disp,16)
                newEA=expression(regs,ids,disp,32)
                oldDest=z.Concat(z.Extract(31,16,regs[dst]),oldEA)
                newDest=z.Concat(z.Extract(31,16,regs[dst]),z.Extract(15,0,newEA))
                oldRegs=list(regs);newRegs=list(regs);oldRegs[dst]=oldDest;newRegs[dst]=newDest
                s=z.Solver();s.add(z.Or(*[a!=b for a,b in zip(oldRegs,newRegs)]));assert s.check()==z.unsat
                name='dst%d-mod%d-rm%d'%(dst,mod,rm);query=O/'proofs'/(name+'.smt2');query.write_text(s.to_smt2())
                proofs.append(dict(shape=name,destination=REG16[dst],address_registers=[REG32[x] for x in ids],
                                   displacement_bits=width,all_displacements_symbolic=bool(width),result='UNSAT',
                                   query=str(query),sha256=d.sha(query.read_bytes()),high_source_bits_unconstrained=True,
                                   full_eight_GPRs_compared=True,EFLAGS='Unmodified by both LEAs'))
                values=[0] if not width else [-128,-1,0,1,127] if width==8 else [-32768,-129,-1,0,1,127,128,32767]
                for number in values:
                    tail=b'' if width==0 else bytes([number&255]) if width==8 else struct.pack('<H',number&65535)
                    old=b'\x66\x67\x8d'+bytes([(mod<<6)|(dst<<3)|rm])+tail
                    oi=next(d.MD.disasm(old,0));assert oi.mnemonic=='lea' and oi.operands[0].size==2 and oi.addr_size==2
                    alternatives=native32(dst,ids,number,len(old))
                    accepted=[]
                    for new in alternatives:
                        ni=next(d.MD.disasm(new,0));assert ni.mnemonic=='lea' and ni.operands[0].size==2 and ni.addr_size==4 and 0x67 not in ni.prefix
                        assert ni.reg_name(ni.operands[0].reg)==REG16[dst]
                        exactOld=expression(regs,ids,q.BV(number,16) if width else None,16)
                        actualNew=z.Extract(15,0,mapped_ea(ni,regs));s=z.Solver();s.add(exactOld!=actualNew);assert s.check()==z.unsat
                        accepted.append(dict(bytes=new.hex(),asm=ni.mnemonic+' '+ni.op_str))
                    rows.append(dict(shape=name,original=old.hex(),original_asm=oi.mnemonic+' '+oi.op_str,
                                     displacement=number,alternatives=accepted,proof=name,
                                     status='SAME_SIZE_UNCONDITIONAL_TEMPLATE' if accepted else 'NO_SAME_SIZE_NATIVE_LEA_ENCODING',
                                     no_zero_upper_precondition=True,no_data_memory_access=True,
                                     no_new_NOP_or_branch=True,bytes_reclaimed=0,production_approval=False))
    # Both prefixes can disappear only when the complete destination is known
    # to equal the complete native EA; truncation alone cannot justify that.
    a,b,c=z.BitVecs('EAX EBX ESI',32);native=b+c
    partial=z.Concat(z.Extract(31,16,a),z.Extract(15,0,native));s=z.Solver();s.add(partial!=native);assert s.check()==z.sat
    counterexample=str(s.model());s=z.Solver();s.add(a==native,partial!=native);assert s.check()==z.unsat
    summary=dict(status='COMPLETE_MODULAR_TEMPLATE_PROOFS_NOT_SITE_APPROVAL',symbolic_shapes=len(proofs),
                 concrete_original_encodings=len(rows),same_size_encodings=sum(bool(r['alternatives']) for r in rows),
                 native_alternatives=sum(len(r['alternatives']) for r in rows),proofs=proofs,encodings=rows,
                 source_high_bits_need_not_be_zero=True,overflow_and_negative_displacements_included=True,
                 segmentation='LEA does not access data memory or use segment bases/limits for the computed result. This is not an EA-equality proof for MOV or memory RMW.',
                 simultaneous_66_67_removal=dict(unconditional_counterexample=counterexample,
                   sufficient_justified_predecessor='LEA EAX,[EBX+ESI] establishes the full result before the partial LEA',
                   old='66678d00',new='8d443300',condition='Old EAX equals EBX+ESI modulo 2^32',result='UNSAT under that predecessor; separate real-site CFG proof required'),
                 admitted_production_sites=0,reclaimed_bytes=0,ISO_unchanged=True)
    (O/'templates.json').write_text(json.dumps(summary,indent=2)+'\n')
    print('LEA16',len(proofs),'all-input/all-displacement proofs;',len(rows),'encodings;',summary['same_size_encodings'],'same-size cases',flush=True)


def inventory():
    report=json.loads((d.R/'reports/operand-prefix-v48/inventory.json').read_text());found=[]
    for row in report['modules']:
        if not row['counts'].get('ADDRESS'):continue
        with gzip.open(row['report'],'rt') as f:r=json.load(f)
        for p in r['prefixes']:
            if p['address_size_prefix'] and p['asm'].startswith('lea '):
                found.append(dict(module=row['module'],sha256=row['sha256'],source=row['source'],format=row['format'],**p))
    (O/'real-sites.json').write_text(json.dumps(dict(status='LINEAR_DISCOVERY_NOT_ADMISSION',sites=found,
        LEA16=sum(x['operand_widths'][0]==16 for x in found),LEA32=sum(x['operand_widths'][0]==32 for x in found),
        instruction_root_and_direct_indirect_entry_proofs_required=True),indent=2)+'\n')
    print('REAL MEDIA LEA+67',len(found),'LEA16',sum(x['operand_widths'][0]==16 for x in found),flush=True)


if __name__=='__main__':generate();inventory()
