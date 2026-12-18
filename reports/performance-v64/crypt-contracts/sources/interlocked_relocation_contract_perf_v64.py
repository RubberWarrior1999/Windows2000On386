"""Offline relocation simulation of native caller alternatives; emits no DLL.

Deleting CALL [IAT] also deletes an absolute relocated operand. Leaving its HIGHLOW
entry behind would corrupt the replacement on a nonpreferred load address.
"""
import collections,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

OUT=R/'reports/performance-v64/crypt-contracts'

def main():
    pefile=dependency('pefile');scan=json.loads((OUT/'system-module-candidates-r2.json').read_text());rows=[]
    for site in scan['sites']:
        if not site['following']['normal_liveness_closed'] or not site.get('proposal'):continue
        proposal=site['proposal'];path=site['image'];assert sha(path)==site['image_SHA256']
        raw=bytearray(open(path,'rb').read());p=pefile.PE(data=bytes(raw));at=proposal['RVA'];end=site['return_RVA'];new=bytes.fromhex(proposal['new']);old=bytes.fromhex(proposal['old'])
        # A shorter encoding is not installed into a longer window. Prefer exact size.
        exact=proposal['exact_size'];r=dict(module=site['module'],RVA=at,return_RVA=end,image_SHA256=site['image_SHA256'],observed_UD_deliveries=site['observed_UD_deliveries'],normal_liveness_closed=True,exact_size=exact,proposal=proposal,relocations=[],rebase_tests=[],integration_approved=False)
        entries=[e for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type and e.rva<end and at<e.rva+4]
        blockers=[]
        for e in entries:
            if e.type!=3 or e.rva!=site['call']['RVA']+2 or site['call']['bytes'][:4]!='ff15':
                blockers.append(dict(RVA=e.rva,type=e.type,reason='not solely the removed absolute IAT operand'));continue
            off=e.struct.get_file_offset();old_word=int.from_bytes(raw[off:off+2],'little');new_word=old_word&0xfff
            assert old_word>>12==3
            raw[off:off+2]=new_word.to_bytes(2,'little')
            r['relocations'].append(dict(operand_RVA=e.rva,entry_file_offset=off,entry_RVA=p.get_rva_from_offset(off),old_word=old_word,new_word=new_word,new_type='IMAGE_REL_BASED_ABSOLUTE padding'))
        r['blockers']=blockers
        if exact and not blockers:
            offset=p.get_offset_from_rva(at);assert bytes(raw[offset:offset+len(old)])==old;raw[offset:offset+len(new)]=new
            for base in [p.OPTIONAL_HEADER.ImageBase,0x50000000,0x10000000]:
                a=pefile.PE(data=open(path,'rb').read());b=pefile.PE(data=bytes(raw));a.relocate_image(base);b.relocate_image(base)
                am=a.get_memory_mapped_image();bm=b.get_memory_mapped_image();assert bm[at:end]==new
                permitted=set(range(at,end))
                for entry in r['relocations']:permitted.update(range(entry['entry_RVA'],entry['entry_RVA']+2))
                diffs=[i for i,(x,y) in enumerate(zip(am,bm)) if x!=y and i not in permitted]
                assert len(am)==len(bm) and not diffs,(site['module'],at,diffs[:8])
                r['rebase_tests'].append(dict(base=base,replacement_bytes_match=True,unexpected_image_differences=0))
            if r['relocations']:
                bad=bytearray(open(path,'rb').read());bad[offset:offset+len(new)]=new;bad_pe=pefile.PE(data=bytes(bad));bad_pe.relocate_image(0x50000000)
                corrupted=bad_pe.get_memory_mapped_image()[at:end]
                assert corrupted!=new
                r['negative_control_unremoved_HIGHLOW']=dict(base=0x50000000,corrupted_bytes=corrupted.hex(),expected_bytes=new.hex(),corruption_detected=True)
        r['offline_relocation_contract_closed']=exact and not blockers and len(r['rebase_tests'])==3
        r['remaining_contracts']=site['open_contracts'];rows.append(r)
    result=dict(source_scan_SHA256=sha(OUT/'system-module-candidates-r2.json'),source_model_SHA256=sha(__file__),sites=rows,modules=dict(collections.Counter(x['module'] for x in rows)),normal_sites=len(rows),exact_size_sites=sum(x['exact_size'] for x in rows),offline_relocation_closed_sites=sum(x['offline_relocation_contract_closed'] for x in rows),DLLs_emitted=0,certified_space=0,production_promoted=False)
    (OUT/'system-module-contracts-r3.json').write_text(json.dumps(result,indent=2))
    print('SIMILAR_CONTRACTS',result['normal_sites'],result['modules'],'rebases_closed',result['offline_relocation_closed_sites'],flush=True)

if __name__=='__main__':main()
