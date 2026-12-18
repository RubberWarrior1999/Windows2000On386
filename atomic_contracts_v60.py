"""Conditional successful-RMW proofs; actual fault/concurrency closure stays open."""
import collections,json,sys
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
from helper_closure_v59 import OUT as PREVIOUS
from atomic_graph_v60 import OUT,put
from portable_register_model_v57 import execute
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from temporary_ssa import overwrite_before_observation
REGS=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
def flags(z,a,b,subtract=False):
    width=a.size();r=a-b if subtract else a+b;sa=z.Extract(width-1,width-1,a)==1;sb=z.Extract(width-1,width-1,b)==1;sr=z.Extract(width-1,width-1,r)==1
    parity=z.Extract(0,0,r)==1
    for bit in range(1,8):parity=z.Xor(parity,z.Extract(bit,bit,r)==1)
    return dict(CF=z.ULT(a,b) if subtract else z.ULT(r,a),PF=z.Not(parity),AF=z.Extract(4,4,a^b^r)==1,ZF=r==0,SF=sr,OF=z.And(sa!=sb if subtract else sa==sb,sr!=sa))
def query(z,name,constraints,contract):
    s=z.Solver();s.set(timeout=10000);s.add(*constraints);text=s.to_smt2();key=sha(text.encode());p=OUT/'proofs'/key;p.parent.mkdir(exist_ok=True,parents=True);p.with_suffix('.smt2').write_text(text,encoding='utf-8',newline='\n');answer=str(s.check())
    row=dict(id=name,result=answer,query=str(p.with_suffix('.smt2')),query_sha256=key,contract=contract,counterexample=str(s.model()) if answer=='sat' else None,unknown_reason=s.reason_unknown() if answer=='unknown' else None,integration_approved=False)
    put('proofs/'+sha(json.dumps([name,contract],sort_keys=True).encode())+'.json',row);return row
def signature_proofs(z):
    rows=[]
    for bits in [8,16,32]:
        m=z.BitVec('memory',bits);one=z.BitVecVal(1,bits);minus=-one;incoming=z.Bool('incoming_CF')
        increment=flags(z,m,one);decrement=flags(z,m,one,True);decrement['CF']=flags(z,m,minus)['CF']
        candidates=[('increment_ADD',increment,flags(z,m,one),'unsat'),('decrement_ADD_minus_one',decrement,flags(z,m,minus),'sat'),('decrement_SUB_one',decrement,flags(z,m,one,True),'sat')]
        dec=flags(z,m,one,True);dec['CF']=incoming;candidates.append(('decrement_DEC',decrement,dec,'sat'))
        sub_cmc=flags(z,m,one,True);sub_cmc['CF']=z.Not(sub_cmc['CF']);candidates.append(('decrement_SUB_CMC',decrement,sub_cmc,'unsat'))
        for name,old,new,expected in candidates:
            contract=dict(width=bits,scope='Flags of recognized XADD+INC/DEC successful-path signature versus proposed RMW; return-value liveness separate',memory_exceptions_and_concurrency_certified=False)
            row=query(z,name+'_'+str(bits),[z.Or(*[old[k]!=new[k] for k in old])],contract);assert row['result']==expected;rows.append(row)
    return rows
def lane(name):
    aliases={'ax':('eax',16,0),'al':('eax',8,0),'ah':('eax',8,8),'cx':('ecx',16,0),'cl':('ecx',8,0),'ch':('ecx',8,8),'dx':('edx',16,0),'dl':('edx',8,0),'dh':('edx',8,8),'bx':('ebx',16,0),'bl':('ebx',8,0),'bh':('ebx',8,8),'si':('esi',16,0),'di':('edi',16,0),'sp':('esp',16,0),'bp':('ebp',16,0)}
    return (name,32,0) if name in REGS else aliases.get(name)
def step(ins,cs):
    control=any(ins.group(g) for g in [cs.CS_GRP_JUMP,cs.CS_GRP_CALL,cs.CS_GRP_RET,cs.CS_GRP_INT,cs.CS_GRP_IRET])
    memory=ins.mnemonic!='lea' and any(o.type==cs.x86.X86_OP_MEM for o in ins.operands)
    supported=ins.mnemonic in ['mov','lea','xchg','add','sub','cmp','neg','imul','shl','sal','xor']
    reads,writes=ins.regs_access();rs=[lane(ins.reg_name(r)) for r in reads if lane(ins.reg_name(r))];ws=[lane(ins.reg_name(r)) for r in writes if lane(ins.reg_name(r))]
    if ins.mnemonic in ['xor','sub'] and len(ins.operands)==2 and all(o.type==cs.x86.X86_OP_REG for o in ins.operands) and ins.operands[0].reg==ins.operands[1].reg:rs=[]
    return dict(reads=rs,writes=ws,memory=memory,control=control,unknown=not supported,exception=ins.mnemonic in ['div','idiv'],RVA=ins.address,bytes=ins.bytes.hex(),assembly=ins.mnemonic+' '+ins.op_str)
def suffix_execute(instructions,initial,initial_flags,z,cs):
    regs=dict(initial);fs=dict(initial_flags);undefined=set()
    for ins in instructions:
        if ins.mnemonic=='xor':
            a=ins.operands;assert len(a)==2 and all(o.type==cs.x86.X86_OP_REG and o.size==4 for o in a) and a[0].reg==a[1].reg,'Only zeroing full XOR modeled'
            regs[ins.reg_name(a[0].reg)]=z.BitVecVal(0,32);fs=dict(CF=z.BoolVal(False),OF=z.BoolVal(False),ZF=z.BoolVal(True),SF=z.BoolVal(False),PF=z.BoolVal(True),AF=z.Bool('undefined_AF_at_'+str(ins.address)));undefined={'AF'}
        else:
            r=execute(bytes(ins.bytes),regs,z,cs,fs);regs=r['regs'];fs=r['flags'];undefined=r['undefined']
    return regs,fs,undefined
def main():
    z=dependency('z3');cs=dependency('capstone');pefile=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;inv=read(PREVIOUS/'inventory.json');images={i['image_sha256']:i for i in inv['images']};rows=[];cache={};proofs=signature_proofs(z)
    for site in inv['sites']:
        if site['instruction']!='xadd':continue
        image=images[site['image_sha256']];row=dict(site=site['id'],module=site['module'],image_sha256=site['image_sha256'],RVA=site['rva'],helper=site['helper'],purpose=site['purpose'],CPU='am386-dx40',integration_approved=False)
        if image['raw_verification']!='fresh_raw_SHA256_verified':row.update(status='HISTORICAL_SNAPSHOT_ONLY_NO_NEW_SITE_PROOF',limitation=image['raw_read_errors']);rows.append(row);continue
        if site['image_sha256'] not in cache:
            raw=Path(image['path']).read_bytes();assert sha(raw)==site['image_sha256'];cache[site['image_sha256']]=pefile.PE(data=raw,fast_load=True)
        operations=[o for o in site['atomic_operations'] if o['instruction']=='xadd']
        if len(operations)!=1:
            row.update(status='MULTIPLE_ATOMIC_OPERATIONS_REQUIRE_JOINT_MODEL');rows.append(row);continue
        at_rva=operations[0]['rva'];row['instruction_RVA']=at_rva
        pe=cache[site['image_sha256']];ins=next(md.disasm(pe.get_data(at_rva,15),at_rva,count=1));assert ins.mnemonic.split()[-1]=='xadd'
        old=bytes(ins.bytes);at=old.find(b'\x0f\xc1');at8=old.find(b'\x0f\xc0');position=at if at>=0 else at8;assert position>=0;new=old[:position]+(b'\x01' if at>=0 else b'\x00')+old[position+2:]
        replacement=next(md.disasm(new,site['rva'],count=1));assert replacement.mnemonic.split()[-1]=='add' and replacement.size==len(new) and replacement.op_str==ins.op_str
        width=ins.operands[0].size*8;row.update(original_instruction=old.hex(),proposal=new.hex(),instruction_bytes_saved=1,operand_bits=width,LOCK_preserved=old[:position]==new[:position],scope='Same encoded operand, width, addressing and prefix; successful abstract RMW only')
        if width!=32 or ins.operands[0].type!=cs.x86.X86_OP_MEM or ins.operands[1].type!=cs.x86.X86_OP_REG:row['status']='UNSUPPORTED_SITE_WIDTH_OR_REGISTER_FORM';rows.append(row);continue
        source=ins.reg_name(ins.operands[1].reg);instructions=[];steps=[];liveness=None
        for following in md.disasm(pe.get_data(at_rva+ins.size,128),at_rva+ins.size):
            instructions.append(following);steps.append(step(following,cs));liveness=overwrite_before_observation(source,steps)
            if liveness['proved'] or liveness.get('index') is not None or len(steps)>=16:break
        row.update(source_register=source,context=steps,liveness=liveness)
        if not liveness or not liveness['proved']:row['status']='SOURCE_REDEFINITION_NOT_PROVED_BEFORE_OBSERVATION';rows.append(row);continue
        initial={r:z.BitVec('initial_'+r,32) for r in REGS};memory=z.BitVec('old_memory',32);initial_flags=flags(z,memory,initial[source]);oldregs=dict(initial);oldregs[source]=memory
        try:
            a,af,au=suffix_execute(instructions,oldregs,initial_flags,z,cs);b,bf,bu=suffix_execute(instructions,initial,initial_flags,z,cs);assert au==bu
            contract=dict(project='windows2000',image_sha256=site['image_sha256'],RVA=site['rva'],CPU='am386-dx40',mode=32,scope='All complete GPR and arithmetic flag endpoints, plus identical abstract RMW update; other EFLAGS unchanged',precondition='Same successful same-address/width/lock-order RMW primitive. Physical faults/permissions/COW/atomicity and entry closure remain independent obligations',new_architectural_or_integration_certificate=False)
            p=query(z,'XADD-context-'+site['id'],[z.Or(*[a[r]!=b[r] for r in REGS],*[af[f]!=bf[f] for f in af])],contract);row.update(status='CONDITIONAL_ENDPOINT_UNSAT' if p['result']=='unsat' else p['result'].upper(),proof=p,measured_cycles=None,all_entries_closed=False)
        except (AssertionError,ValueError) as e:row.update(status='UNSUPPORTED_SUFFIX_MODEL_NOT_A_PROOF',reason=str(e))
        rows.append(row)
    assert sum(r['purpose']=='atomic_compatibility' for r in rows)==2594
    put('XADD-compatible-proposals.json',dict(rows=rows,counts=dict(collections.Counter(r['status'] for r in rows)),proposals_are_not_integration_certificates=True,measured_new_windows=0))
    put('signature-flag-proofs.json',dict(proofs=proofs,conclusion='Increment may share ADD flags; Decrement substitutions cannot silently discard CF/AF obligations. A recognized byte signature is not by itself a complete caller liveness proof.'))
    print('XADD STUDY',dict(collections.Counter(r['status'] for r in rows)),flush=True)
if __name__=='__main__':main()
