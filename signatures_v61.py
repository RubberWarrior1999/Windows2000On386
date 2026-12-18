"""Independent concrete guard interpreter and exhaustive one-bit mutations."""
import collections,sys
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from contracts_v61 import OUT,put
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
from version_contracts import recognize,may_cache_without_rechecking

def main():
    cs=dependency('capstone');pf=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    inv=read(R/'reports/helper-closure-v59/inventory.json');images={r['image_sha256']:r for r in inv['images']};hs={r['id']:r for r in inv['helpers']};records=read(R/'reports/helper-closure-v59/external-code-read-contracts.json')['records'];cache={};rows=[]
    for record in records:
        h=hs[record['source_helper']];identity=h['image_sha256'];g=record['guard']
        if identity not in cache:
            raw=Path(images[identity]['path']).read_bytes();assert sha(raw)==identity;cache[identity]=pf.PE(data=raw,fast_load=True)
        body=cache[identity].get_data(h['start'],h['bytes']);ops=list(md.disasm(body,h['start']));by={i.address:i for i in ops};first=next(i.address for i in ops if i.mnemonic=='cmp');success=next(i.address for n,i in enumerate(ops[:-1]) if i.mnemonic=='pop' and i.op_str=='eax' and ops[n+1].mnemonic=='popfd')
        def evaluate(pointer,data,readable=None):
            pc=first;eq=None;trace=[]
            for _ in range(64):
                if pc==success:return dict(accepted=True,trace=trace)
                ins=by[pc];a=ins.operands
                if ins.mnemonic=='cmp':
                    mem=a[0];width=mem.size;constant=a[1].imm&((1<<(width*8))-1)
                    if mem.mem.base:
                        assert mem.mem.base==cs.x86.X86_REG_EAX and mem.mem.disp==g['iat_rva'];value=pointer;trace.append(['IAT',width])
                    else:
                        offset=(mem.mem.disp&0xffffffff)-g['pointer'];assert 0<=offset and offset+width<=len(data)
                        if readable is not None and offset+width>readable:return dict(accepted=False,fault=True,trace=trace+[('fault',offset,width)])
                        value=int.from_bytes(data[offset:offset+width],'little');trace.append(['code',offset,width])
                    eq=value==constant;pc+=ins.size
                elif ins.mnemonic in ['je','jne']:pc=a[0].imm&0xffffffff if eq==(ins.mnemonic=='je') else pc+ins.size
                else:
                    assert ins.mnemonic=='mov' and ins.op_str.startswith('eax, dword ptr [eax + ')
                    return dict(accepted=False,trace=trace,fallback_RVA=pc)
            raise AssertionError('Unexpected guard loop')
        variants=[bytes.fromhex(g[k]) for k in ['implementation_bytes','alternative_bytes']];tests=0
        for body_variant in variants:
            assert evaluate(g['pointer'],body_variant)['accepted'];tests+=1
            assert not evaluate(g['pointer']^4,body_variant)['accepted'];tests+=1
            for offset in range(len(body_variant)):
                for bit in range(8):
                    changed=bytearray(body_variant);changed[offset]^=1<<bit;expected=bytes(changed) in variants;assert evaluate(g['pointer'],changed)['accepted']==expected;tests+=1
        truncated=[dict(readable=n,result=evaluate(g['pointer'],variants[0],n)) for n in range(len(variants[0]))]
        assert all(r['result'].get('fault') for r in truncated)
        rows.append(dict(helper=h['id'],symbol=record['imported_symbol'],image_sha256=identity,body_sha256=sha(body),tests=tests,truncated_signature_reads=truncated,passed=True,guard_removal_authorized=False))
    # Production lists remain empty until each new implementation is certified.
    sample=records[0];fallback=recognize([],project='windows2000',image_sha256=sample['source_image'],symbol=sample['imported_symbol'],CPU='am386-dx40',live_bytes=bytes.fromhex(sample['guard']['implementation_bytes']),pointer=sample['guard']['pointer'],epoch=0,required_contract='functional-memory-atomicity-faults');assert fallback['action']=='fallback'
    put('signature-audit.json',dict(rows=rows,mutations_and_matches=sum(r['tests'] for r in rows),passed=all(r['passed'] for r in rows),production_version_registry=[],new_implementation_certificates=0,cache_without_rechecking_allowed=may_cache_without_rechecking({}),requirements=['Exact project/image/CPU/symbol/pointer and runtime code hash','Semantic contract including return values, all live flags and callers','Fault/permission/COW and atomicity contract','Loader lifetime and synchronized IAT/code mutation','Fallback retained for every unknown or changed state'],new_recognition_implementations_are_proposals_only=True))
    print('SIGNATURE AUDIT',len(rows),'guards;',sum(r['tests'] for r in rows),'mutation/match tests',flush=True)

if __name__=='__main__':main()
