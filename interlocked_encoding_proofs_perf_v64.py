"""Check every generated pointer-setup/RMW encoding with a source-bound BV proof."""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from interlocked_contract_scan_perf_v64 import md,cs

OUT=R/'reports/performance-v64/crypt-contracts'

def main():
    z=dependency('z3');scan=json.loads((OUT/'system-module-candidates-r2.json').read_text());regs={n:z.BitVec('encoding_input_'+n,32) for n in ['eax','ecx','edx','ebx','esp','ebp','esi','edi']}
    load=z.Array('common_initial_word_read',z.BitVecSort(32),z.BitVecSort(32));proofs={};bindings=[];directory=OUT/'proofs';directory.mkdir(exist_ok=True)
    def ea(i,op,state):
        assert i.addr_size==4 and not op.mem.segment
        value=z.BitVecVal(op.mem.disp,32)
        if op.mem.base:value+=state[i.reg_name(op.mem.base)]
        if op.mem.index:value+=state[i.reg_name(op.mem.index)]*op.mem.scale
        return value
    def value(i,op,state):
        assert op.size==4
        if op.type==cs.x86.X86_OP_REG:return state[i.reg_name(op.reg)]
        if op.type==cs.x86.X86_OP_MEM:return z.Select(load,ea(i,op,state))
        raise AssertionError('unsupported pointer source')
    for site in scan['sites']:
        if not site['following']['normal_liveness_closed']:continue
        for variant in site.get('alternatives',[]):
            before=list(md.disasm(bytes.fromhex(variant['old']),variant['RVA']));after=list(md.disasm(bytes.fromhex(variant['new']),variant['RVA']))
            assert before[-1].mnemonic=='call' and before[-2].mnemonic=='push'
            key=(b''.join(i.bytes for i in before[:-1]).hex(),variant['new'],site['kind'])
            if key not in proofs:
                old=dict(regs);new=dict(regs)
                for i in before[:-2]:
                    assert i.mnemonic=='lea' and i.reg_name(i.operands[0].reg)=='eax';old['eax']=ea(i,i.operands[1],old)
                pointer=value(before[-2],before[-2].operands[0],old)
                for i in after[:-1]:
                    assert i.reg_name(i.operands[0].reg)=='ecx' and i.mnemonic in ['lea','mov']
                    new['ecx']=ea(i,i.operands[1],new) if i.mnemonic=='lea' else value(i,i.operands[1],new)
                rmw=after[-1];assert rmw.mnemonic==('lock inc' if site['kind']==1 else 'lock dec') and rmw.operands[0].size==4
                difference=z.Or(ea(rmw,rmw.operands[0],new)!=pointer,new['ecx']!=pointer,*[new[r]!=regs[r] for r in ['edx','ebx','esp','ebp','esi','edi']])
                s=z.Solver();s.set(timeout=5000);s.add(difference);answer=str(s.check());assert answer=='unsat',(key,answer)
                raw=s.to_smt2().encode();h=hashlib.sha256(raw).hexdigest();(directory/(h+'.smt2')).write_bytes(raw)
                proofs[key]=dict(result=answer,query_SHA256=h,old_argument_setup=key[0],new=key[1],kind=key[2])
            bindings.append(dict(module=site['module'],image_SHA256=site['image_SHA256'],RVA=variant['RVA'],old=variant['old'],new=variant['new'],exact_size=variant['exact_size'],query_SHA256=proofs[key]['query_SHA256']))
    result=dict(queries=list(proofs.values()),bindings=bindings,unique_encoding_pairs=len(proofs),source_model_SHA256=sha(__file__),scope='Pointer setup, RMW effective address/width, ECX and preserved registers only. This is not a whole-block, stack-shadow, fault, concurrency, relocation or performance certificate.',integration_approved=False)
    (OUT/'encoding-proofs.json').write_text(json.dumps(result,indent=2));print('ENCODING_PROOFS',len(proofs),'pairs',len(bindings),'source-bound alternatives',flush=True)

if __name__=='__main__':main()
