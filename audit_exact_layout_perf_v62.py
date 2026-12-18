"""Same-window gates; unknown indirect transfers remain explicitly open."""
import json,struct
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from portable_division_audit_v57 import graphs
OUT=R/'reports/performance-v62'
def main():
    images={r['module']:r for r in json.loads((OUT/'active-inventory.json').read_text())['images']};rows=[];loaded={}
    for site in json.loads((OUT/'exact-encoding.json').read_text())['sites']:
        if not site['exact_length_alternatives']:continue
        image=images[site['module']]
        if site['module'] not in loaded:
            assert sha(image['path'])==site['SHA256'];gs,raw=graphs(image['path']);pe=dependency('pefile').PE(image['path']);loaded[site['module']]=(gs[0],raw,pe)
        g,raw,pe=loaded[site['module']];at=site['RVA'];end=at+len(bytes.fromhex(site['original']));section=pe.get_section_by_rva(at);incoming=[];refs=[]
        for i in g['ins'].values():
            if i.mnemonic.startswith(('j','call','loop')) and len(i.operands)==1 and i.operands[0].type==2:
                target=i.operands[0].imm
                if at<target<end:incoming.append(dict(source=i.address,target=target,assembly=i.mnemonic+' '+i.op_str))
        for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
            for fix in block.entries:
                if fix.type!=3:continue
                value=struct.unpack('<I',pe.get_data(fix.rva,4))[0]-pe.OPTIONAL_HEADER.ImageBase
                if at<value<end:refs.append(dict(pointer_RVA=fix.rva,target_RVA=value,kind='PE_HIGHLOW_ABSOLUTE_INTERIOR_POINTER'))
        exports=[x.address for x in getattr(pe,'DIRECTORY_ENTRY_EXPORT',type('E',(),{'symbols':[]})()).symbols if at<x.address<end]
        cs=dependency('capstone');decoded=list(cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32).disasm(bytes.fromhex(site['original']),at))
        rooted=bool(decoded) and sum(i.size for i in decoded)==end-at and all(i.address in g['ins'] and bytes(i.bytes)==bytes(g['ins'][i.address].bytes) and i.address not in g['bad'] for i in decoded)
        rows.append(dict(module=site['module'],SHA256=site['SHA256'],RVA=at,end_RVA=end,source_window_matches=pe.get_data(at,end-at).hex()==site['original'],
            rooted_disassembly_matches_source=rooted,
            source_section=section.Name.decode(errors='replace').strip('\0'),section_discardable=bool(section.Characteristics&0x2000000),section_writable=bool(section.Characteristics&0x80000000),
            known_interior_direct_transfers=incoming,known_relocated_interior_pointers=refs,interior_exports=exports,relocation_bytes_in_window=[a for a in sorted(g['fixups']) if at<=a<end],
            same_outer_window=True,same_code_page=(at>>12)==((end-1)>>12),all_alternatives_same_size=all(len(bytes.fromhex(a['new']))==end-at for a in site['exact_length_alternatives']),
            no_later_branch_or_table_redistribution_needed=True,space_recovered=0,unknown_indirect_transfers_module=len(g['unknown']),
            no_known_interior_entry=not(incoming or refs or exports),all_indirect_entries_proved=False,code_observers_closed=False,exception_recovery_closed=False,
            space_consumer_lifetime='INIT only if independently certified' if section.Characteristics&0x2000000 else 'No lifetime certificate',
            priority_note='INIT/discardable: measure boot execution, never attribute steady-state frequency' if section.Characteristics&0x2000000 else 'Need workload-specific dynamic frequency',
            approved_for_system_installation=False,production_promoted=False))
    (OUT/'exact-layout.json').write_text(json.dumps(dict(sites=rows,scope='Known rooted transfers, PE HIGHLOW pointers, exports and relocation footprints only; absence of known references is not closure of computed entries or observers'),indent=2));print([(r['module'],hex(r['RVA']),r['source_section'],r['no_known_interior_entry']) for r in rows])
if __name__=='__main__':main()
