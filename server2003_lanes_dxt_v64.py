"""Fresh Server 2003 image-bound register proofs; no Win2000 certificate import."""
import collections,hashlib,inspect,time
from pathlib import Path
from dxt_v64_common import R,OUT,SHARED,dependency,read,put,sha
from contract_library_v64 import ProofCache,space_ledger
import lane_permutation_search as L
import flag_grammar as G
from research_dxt_lanes_v63 import symbolic
import direct_386_backend as D


def main():
    started=time.perf_counter();z=dependency('z3');cs=dependency('capstone');cache=ProofCache(OUT/'server2003/SMT-cache',z)
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    old=R/'reports/atomic-contracts-v61/DXTMSFT/permutation-corpus-v62/images'
    all_records=[read(p) for p in sorted(old.glob('Server2003-*.json'))]
    priority=lambda r:0 if Path(r['path']).name.lower().startswith(('ntoskrnl','ntkrnl','ntdll','win32k','gdi32','tcpip','ntfs','fastfat','stor','srv','services','csrss')) else 1
    all_records.sort(key=lambda r:(priority(r),r['path']))
    images=[];certificates=[];proposals={};skipped=[];ledger=[]
    model=hashlib.sha256((inspect.getsource(L)+inspect.getsource(G)).encode()).hexdigest()
    for n,record in enumerate(all_records):
        p=Path(record['path'])
        if not p.exists():skipped.append(dict(path=str(p),reason='SOURCE_MISSING'));continue
        raw=p.read_bytes();digest=hashlib.sha256(raw).hexdigest()
        if digest!=record['image_sha256']:skipped.append(dict(path=str(p),reason='SOURCE_HASH_CHANGED'));continue
        pe=D.pefile.PE(data=raw,fast_load=True)
        build=f'PE32-timestamp-{pe.FILE_HEADER.TimeDateStamp:08x}-image-{pe.OPTIONAL_HEADER.SizeOfImage:x}'
        images.append(dict(path=str(p),image_sha256=digest,build=build,module=p.name))
        for row in record['matches']:
            assert row['family']=='register_swap_preserve_temporary'
            original=bytes.fromhex(row['old']);assert pe.get_data(row['RVA'],len(original))==original
            code=row['old'];groupkey=hashlib.sha256((model+'|'+code).encode()).hexdigest()
            if groupkey not in proposals:
                saved=OUT/'server2003/groups'/f'{groupkey}.json'
                if saved.exists():result=read(saved)
                else:
                    def ops(blob):
                        items=[]
                        for i in md.disasm(bytes.fromhex(blob),0):
                            assert i.mnemonic in ('mov','xchg') and all(o.type==cs.x86.X86_OP_REG for o in i.operands)
                            a,b=[i.reg_name(o.reg) for o in i.operands]
                            items.append(dict(operation=i.mnemonic,destination=a,source=b,width=i.operands[0].size*8,mode=32,hex=i.bytes.hex(),form='decoded_source'))
                        return items
                    original_ops=ops(code);seed=ops(row['new']);owners={G.ALIASES[x][0] for op in original_ops for x in (op['destination'],op['source'])}
                    registers=[name for name,(full,w,s) in G.ALIASES.items() if full in owners]
                    result=L.search(original_ops,registers,32,seeds=[seed],max_states=16000,beam=256)
                    result.update(model_sha256=model,original_hex=code,scope='Grammar proposal only, no image certificate or measured costs')
                    put('server2003/groups/'+groupkey+'.json',result)
                proposals[groupkey]=result
            result=proposals[groupkey];best=min(result['candidates'],key=lambda r:(r['bytes'],r['hex']))
            identity=dict(OS='Server2003',image_sha256=digest,build=build,mode=32,CPU_contract='386-compatible-register-MOV-XCHG',RVA=row['RVA'],old=code,new=best['hex'],model_sha256=model,observables='eight_full_GPR_and_modeled_flags')
            a=symbolic(code,32,z,cs);b=symbolic(best['hex'],32,z,cs)
            theorem=cache.equivalence(z.BoolVal(True),G.different(a,b,z),identity,paths=[z.BoolVal(True)])
            assert theorem['normal_state_proved']
            widths=sorted({i.operands[0].size*8 for i in md.disasm(original,0)})
            certificate=dict(identity=identity,module=p.name,path=str(p),file_offset=pe.get_offset_from_rva(row['RVA']),
                old_bytes=len(original),new_bytes=best['bytes'],potential_bytes=len(original)-best['bytes'],
                operand_widths=widths,full_container_registers=True,temporary_output_preserved=True,temporary_liveness='UNKNOWN; no dead temporary assumption',
                flags='preserved',memory_operands=False,exceptions='Instruction-fetch/layout/entries/code-observers remain open',
                reachability='DECODED_ONLY',references='NOT_CLOSED',dynamic_frequency=None,CPU_measurements=None,
                priority=priority(record),priority_basis='module role heuristic; not a measured frequency',
                theorem=theorem,integration_certificate=None,certified_bytes=0,
                source_old_catalogue_sha256=hashlib.sha256(original).hexdigest(),imported_Windows2000_certificates=False)
            certificates.append(certificate)
            put('server2003/certificates/'+digest+'-'+hex(row['RVA'])+'.json',certificate)
            if len(original)>best['bytes']:
                ledger.append(dict(OS='Server2003',image_sha256=digest,build=build,interval=[row['RVA']+best['bytes'],row['RVA']+len(original)],certified=False,assigned=False,reused=False,trampolines_removed=0))
        pe.close()
        if (n+1)%100==0:
            put('server2003/progress.json',dict(images=n+1,certificates=len(certificates),groups=len(proposals),seconds=time.perf_counter()-started));print('Server2003',n+1,'images;',len(certificates),'normal-state certificates',flush=True)
    books=space_ledger(ledger);put('server2003/space-ledger.json',books)
    put('server2003/inventory.json',dict(images=images,skipped=skipped,certificates=[dict(image_sha256=c['identity']['image_sha256'],RVA=c['identity']['RVA'],module=c['module'],widths=c['operand_widths'],potential_bytes=c['potential_bytes'],priority=c['priority']) for c in certificates]))
    put('server2003/summary.json',dict(images_checked=len(images),historical_images=len(all_records),normal_state_certificates=len(certificates),unique_synthesis_groups=len(proposals),
        width_counts=dict(collections.Counter(str(c['operand_widths']) for c in certificates)),
        potential_union_bytes=sum(b['potential']['bytes'] for b in books),certified_bytes=0,assigned_bytes=0,reused_bytes=0,trampolines_removed=0,
        historical_Windows2000_relays_imported=0,cache_metrics=cache.metrics,seconds=time.perf_counter()-started,skipped=skipped,
        new_mixed_width_scan='Grammar includes partial lanes; corpus here is the 1313 previously identified windows. Additional byte scanning has independent coverage.',global_optimality=False))
    print('Server2003 complete',len(images),len(certificates),len(proposals),flush=True)


if __name__=='__main__':main()
