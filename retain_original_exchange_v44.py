"""Strict generic Exchange policy: original bytes, no active native selector.

Keep every old helper/selector byte and RVA. Restore the ordinary DLL entry and
pre-mark the old selector's one-time state as already entered, so an unexpected
reference to that retained selector cannot enable the rejected rewrite either.
Selector-space compaction for other DLLs is left entirely independent.
"""
import json,struct,copy
from pathlib import Path
import direct_386_backend as d
from pe_append_raw_v35 import checksum
R=d.R;O=R/'installer-v44'

def main():
    O.mkdir(exist_ok=True);(O/'user').mkdir(exist_ok=True);assert not (O/'exchange-policy.json').exists()
    previous=json.loads((R/'installer-v43/encodings.json').read_text());rows=[]
    for old in previous['modules']:
        if old['module']!='kernel32.dll':continue
        raw=Path(old['path']).read_bytes();assert d.sha(raw)==old['sha256'];p=d.pefile.PE(data=raw);pristine=Path(old['source']).read_bytes();assert d.sha(pristine)==old['original_sha256'];orig=d.pefile.PE(data=pristine)
        assert not p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size,'TLS callbacks need separate disable proof'
        assert old['original_entry_rva']==orig.OPTIONAL_HEADER.AddressOfEntryPoint==old['resume_entry_rva']
        assert p.get_data(old['original_entry_rva'],32)==orig.get_data(old['original_entry_rva'],32)
        export=lambda pe:{(x.name,x.ordinal):(x.address,x.forwarder) for x in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        assert export(p)==export(orig)
        for plan in old['selected']:
            assert plan['kind']=='exchange_function' and p.get_data(plan['rva'],plan['window_size']).hex()==plan['window_bytes']
        data=bytearray(raw);entryoff=p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint');checkoff=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');stateoff=p.get_offset_from_rva(old['state_rva'])
        struct.pack_into('<I',data,entryoff,old['original_entry_rva']);struct.pack_into('<I',data,stateoff,1);struct.pack_into('<I',data,checkoff,checksum(bytes(data)))
        data=bytes(data);q=d.pefile.PE(data=data,fast_load=True);assert q.generate_checksum()==checksum(data)==q.OPTIONAL_HEADER.CheckSum
        allowed=((entryoff,entryoff+4),(checkoff,checkoff+4),(stateoff,stateoff+4));assert len(data)==len(raw)
        assert all(a==b or any(lo<=i<hi for lo,hi in allowed) for i,(a,b) in enumerate(zip(raw,data)))
        assert all(p.get_data(x['rva'],x['window_size'])==q.get_data(x['rva'],x['window_size']) for x in old['selected'])
        dest=O/'user'/(old['sha256'][:16]+'-kernel32.dll');dest.write_bytes(data)
        row=copy.deepcopy(old);row.update(path=str(dest),sha256=d.sha(data),source_path=old['path'],source_sha256=old['sha256'],
            checksum=q.OPTIONAL_HEADER.CheckSum,entry_rva=old['original_entry_rva'],disabled_selector_rva=old['entry_rva'],disabled_selector_state=1,
            native_XCHG_replacement_enabled=False,old_helpers_retained_byte_identical=True,allowed_delta_file_ranges=allowed,
            original_route='Original InterlockedExchange CAS loop. 386 uses the existing exact-site compatibility handler; native capable CPUs retain their original instruction path.',
            requires_no_new_per_operation_CPU_selector=True)
        rows.append(row);print('Retained original',hex(old['selected'][0]['rva']),'variant',hex(bytes.fromhex(old['selected'][0]['window_bytes'])[10]),flush=True)
    assert len(rows)==2
    report=dict(iteration=44,status='BUILT_NOT_TESTED',modules=rows,selector_compaction_source=str(R/'installer-v43/encodings.json'),
        generic_native_XCHG_approved=False,no_safe_profitable_generic_register_preparation_demonstrated=True,
        fallback_requested_by_user_applied=True,UP_and_MP_original_prefix_variants_preserved=True,
        all_previous_versions_unchanged=True,auxiliary_code_removed=0,new_hot_path_checks=0,physical_growth=0,
        promotion_status='BLOCKED_UNTIL_RETROSPECTIVE_AND_GUEST_VALIDATION_COMPLETE',VM_modified=False)
    (O/'exchange-policy.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':main()
