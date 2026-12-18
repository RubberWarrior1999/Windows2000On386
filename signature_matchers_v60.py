"""Verify actual local guard CMP/Jcc paths, not only manifest signature strings."""
import collections
from pathlib import Path
from active_helpers_v58 import dependency,read,sha
from atomic_graph_v60 import OUT,put
from helper_closure_v59 import OUT as PREVIOUS
from atomic_contracts_v60 import query

def main():
    z=dependency('z3');cs=dependency('capstone');pf=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    inv=read(PREVIOUS/'inventory.json');images={x['image_sha256']:x for x in inv['images']};helpers={x['id']:x for x in inv['helpers']};guards=read(PREVIOUS/'external-code-read-contracts.json');cache={};rows=[]
    for record in guards['records']:
        helper=helpers[record['source_helper']];image=images[record['source_image']];g=record['guard'];row=dict(helper=helper['id'],module=helper['module'],image_sha256=helper['image_sha256'],symbol=record['imported_symbol'],integration_certificate=None)
        try:
            assert image['raw_verification']=='fresh_raw_SHA256_verified','No fresh source image'
            if helper['image_sha256'] not in cache:
                raw=Path(image['path']).read_bytes();assert sha(raw)==helper['image_sha256'];cache[helper['image_sha256']]=pf.PE(data=raw,fast_load=True)
            pe=cache[helper['image_sha256']];body=pe.get_data(helper['start'],helper['bytes']);ins=list(md.disasm(body,helper['start']));by={i.address:i for i in ins}
            assert sum(i.size for i in ins)==len(body),'Incomplete helper decode'
            success=next(i.address for n,i in enumerate(ins[:-1]) if i.mnemonic=='pop' and i.op_str=='eax' and ins[n+1].mnemonic=='popfd')
            first=next(i.address for i in ins if i.mnemonic=='cmp');signature=bytes.fromhex(g['implementation_bytes']);alternative=bytes.fromhex(g['alternative_bytes']);assert len(signature)==len(alternative)
            mem=[z.BitVec('code_byte_'+str(n),8) for n in range(len(signature))];iat=z.BitVec('IAT_pointer',32)
            accepted=[];failures=set();reads=[];paths=[];work=[(first,z.BoolVal(True),[],set(),None)]
            while work:
                at,condition,trace,visited,equal=work.pop()
                assert at not in visited,'Cyclic guard path';visited=visited|{at}
                if at==success:accepted.append(condition);paths.append(dict(outcome='specialized',reads=trace));continue
                i=by.get(at);assert i is not None,'Guard escapes helper'
                if i.mnemonic=='cmp':
                    a,b=i.operands;assert a.type==cs.x86.X86_OP_MEM and b.type==cs.x86.X86_OP_IMM
                    if a.mem.base==cs.x86.X86_REG_EAX and a.mem.index==0 and a.mem.disp==g['iat_rva']:
                        assert a.size==4;value=iat;observation=dict(RVA=at,kind='IAT',width=4,offset=g['iat_rva'])
                    else:
                        assert a.mem.base==0 and a.mem.index==0,'Unsupported guard address'
                        offset=(a.mem.disp&0xffffffff)-g['pointer'];assert 0<=offset and offset+a.size<=len(mem),'Read outside declared signature'
                        octets=mem[offset:offset+a.size];value=octets[0] if len(octets)==1 else z.Concat(*reversed(octets));observation=dict(RVA=at,kind='implementation_code',width=a.size,offset=offset)
                    reads.append(observation);equal=value==z.BitVecVal(b.imm,a.size*8);work.append((at+i.size,condition,trace+[observation],visited,equal))
                elif i.mnemonic in ['je','jne']:
                    assert equal is not None and i.operands[0].type==cs.x86.X86_OP_IMM
                    take=equal if i.mnemonic=='je' else z.Not(equal);target=i.operands[0].imm&0xffffffff
                    work.append((target,z.And(condition,take),trace,visited,equal));work.append((at+i.size,z.And(condition,z.Not(take)),trace,visited,equal))
                else:
                    # A mismatch must arrive at the exact existing IAT-tailcall fallback.
                    a=i.operands;assert i.mnemonic=='mov' and len(a)==2 and a[0].type==cs.x86.X86_OP_REG and a[0].reg==cs.x86.X86_REG_EAX and a[1].type==cs.x86.X86_OP_MEM and a[1].mem.base==cs.x86.X86_REG_EAX and a[1].mem.disp==g['iat_rva'],'Unknown guard exit'
                    failures.add(at);paths.append(dict(outcome='original_IAT_fallback',reads=trace,RVA=at))
            intended=z.And(iat==g['pointer'],z.Or(z.And(*[v==b for v,b in zip(mem,signature)]),z.And(*[v==b for v,b in zip(mem,alternative)])))
            proof=query(z,'guard-'+helper['id'],[z.Or(*accepted)!=intended],dict(image_sha256=helper['image_sha256'],helper=helper['id'],scope='Guard branch acceptance only, assuming successful code/IAT reads and correct existing get-PC preamble; not memory-fault, concurrency, fallback ABI or integration certification'))
            assert proof['result']=='unsat','Matcher differs from declared whitelist'
            row.update(status='ACTUAL_GUARD_ACCEPTANCE_UNSAT',body_sha256=sha(body),signature_length=len(signature),success_RVA=success,fallback_RVAs=sorted(failures),ordered_read_paths=paths,unique_reads=list({(r['RVA'],r['kind']):r for r in reads}.values()),proof=proof,preservation='Retain exact guards and fallback, or prove a replacement whitelist, its memory read behavior and all caller/implementation contracts')
        except (AssertionError,OSError,StopIteration,ValueError) as exc:row.update(status='NOT_PROVED',reason=str(exc))
        rows.append(row)
    put('actual-signature-matchers.json',dict(rows=rows,counts=dict(collections.Counter(r['status'] for r in rows)),modified_helpers=0,code_read_fault_equivalence_certified=False))
    print('GUARDS',dict(collections.Counter(r['status'] for r in rows)),flush=True)

if __name__=='__main__':main()
