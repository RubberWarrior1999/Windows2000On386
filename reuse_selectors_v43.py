"""Rebuild the complete v42 selector inside its exact older reservation.

No function/address moves, no redirection to freed code, no new hot-path branch.
Prove the old selector byte-for-byte with its original generator before reusing
that *same active selector*, rather than guessing that padding is unreferenced.
"""
import json,copy,struct
from pathlib import Path
import direct_386_backend as d
import build_interlocked_v34 as common
from pe_append_raw_v35 import checksum
R=d.R;O=R/'installer-v43'

def main():
    parent=json.loads((R/'installer-v42/encodings.json').read_text());assert parent['status']=='OFFLINE_TESTED'
    assert not (O/'encodings.json').exists();(O/'user').mkdir(parents=True,exist_ok=True)
    originals=[*json.loads((R/'installer-v35/user-atomics.json').read_text())['modules'],*json.loads((R/'installer-v34/interlocked.json').read_text())['modules']]
    results=[]
    for row in parent['modules']:
        old=next(x for x in originals if x['sha256']==row['source_sha256']);raw=Path(old['path']).read_bytes();assert d.sha(raw)==old['sha256'];p=d.pefile.PE(data=raw)
        def generate(plans):return common.selector(p,plans,old['entry_rva'],old['state_rva'],old['status_rva'],old['flags_rva'],parent['ntdll_selection'],iat=old['ntprotect_iat'],resume=old['resume_entry_rva'])[0]
        oldcode=generate(old['selected']);newcode=generate(row['selected'])
        assert p.get_data(old['entry_rva'],len(oldcode))==oldcode,'Generator must identify the entire original active selector exactly'
        print(row['module'],'selector sizes',len(oldcode),len(newcode),flush=True)
        assert len(newcode)<=len(oldcode),'No overwrite past the proven reservation'
        new=bytearray(raw);off=p.get_offset_from_rva(old['entry_rva']);new[off:off+len(newcode)]=newcode
        check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',new,check,checksum(bytes(new)))
        new=bytes(new);assert len(new)==len(raw);q=d.pefile.PE(data=new,fast_load=True)
        assert q.generate_checksum()==q.OPTIONAL_HEADER.CheckSum==checksum(new)
        assert q.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
        assert q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
        allowed=((off,off+len(newcode)),(check,check+4));assert all(a==b or any(lo<=i<hi for lo,hi in allowed) for i,(a,b) in enumerate(zip(raw,new)))
        # No selector pointer or RVA changes: direct/indirect callers retain the
        # same target, original functions and old helpers retain every address.
        # Data/immediates inside this generated selector are not separate APIs.
        for k in ('entry_rva','state_rva','status_rva','flags_rva'):
            assert old[k]<p.OPTIONAL_HEADER.SizeOfImage
        dest=O/'user'/(old['sha256'][:16]+'-'+row['module']);dest.write_bytes(new)
        m=copy.deepcopy(row);m.update(path=str(dest),sha256=d.sha(new),source_path=old['path'],source_sha256=old['sha256'],
            entry_rva=old['entry_rva'],state_rva=old['state_rva'],status_rva=old['status_rva'],flags_rva=old['flags_rva'],
            selector_size=len(newcode),checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage,
            bytes_reused_in_existing_selector=len(newcode),bytes_smaller_than_v42=Path(row['path']).stat().st_size-len(new),
            old_selector_reservation=len(oldcode),unexecuted_tail_not_reused=len(oldcode)-len(newcode),
            file_size_before=len(raw),file_size_after=len(new),selector_RVA_unchanged=True,no_new_selector_or_state_allocation=True,
            allowed_delta_file_ranges=allowed,old_selector_reconstructed_exactly=True,old_selector_retained_unreached=False)
        results.append(m);print(m['module'],'reused',len(newcode),'bytes; removed v42 growth',m['bytes_smaller_than_v42'],flush=True)
    out=copy.deepcopy(parent);out.update(iteration=43,status='BUILT_NOT_TESTED',modules=results,tests=None,
        selector_reservation_bytes_reused=sum(x['bytes_reused_in_existing_selector'] for x in results),
        total_file_bytes_smaller_than_v42=sum(x['bytes_smaller_than_v42'] for x in results),
        extra_hot_path_branches=0,helpers_consolidated=0,operation_trampolines_eliminated=0,
        module_selection_RVAs_unchanged=True,original_486_routes_retained=True,VM_modified=False,live_Windows_boot_tested=False)
    (O/'encodings.json').write_text(json.dumps(out,indent=2)+'\n');print('BUILT43',flush=True)

if __name__=='__main__':main()
