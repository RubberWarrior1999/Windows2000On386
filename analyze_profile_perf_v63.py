"""Observed counts and explicit unknowns, without inclusive/exclusive double counting."""
import collections,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_objects_v59 import Memory
OUT=R/'reports/performance-v63/profile-workload'

def main():
    result=json.loads((OUT/'result.json').read_text());p=json.loads((OUT/'counters.json').read_text());assert result['stopped_snapshot']
    cpu=p['actual_CPU'];assert cpu['family']=='am386dx' and cpu['hz']==40000000 and cpu['multiplier']==1 and cpu['bus_hz']==40000000
    targets=json.loads((OUT/'targets.json').read_text());bindings={int(str(x['id']),16):x for x in targets};counts=[];sites={}
    for g in p['groups']:
        for t in g['targets']:
            assert t['id'] in bindings;b=bindings[t['id']];assert t['pc']==b['pc'] and t['bytes']==b['bytes']
            key=(t['id'],t['pc']);assert key not in sites;sites[key]=True
            counts.append(dict(b,configured_hex_ID=t['id'],**{k:v for k,v in t.items() if k not in ['pc','id','bytes']},scope='Boot through frozen completion; includes other processes, not workload-only',full_helper_cost=None,complete_source_lifetime_certificate=False))
    assert len(counts)==len(targets)
    modules=[];map_errors=[];loaded=[];ram=(OUT/'guest-ram.bin').read_bytes();kernel=Memory(ram,int(result['CR3'],16))
    def walk(mem,head,kind):
        at=mem.d(head);previous=head;seen=set()
        while at!=head:
            assert at not in seen and len(seen)<256 and mem.d(at+4)==previous;seen.add(at)
            loaded.append(dict(name=mem.name(at+0x2c).lower(),base=mem.d(at+0x18),size=mem.d(at+0x20),kind=kind));previous=at;at=mem.d(at)
        assert mem.d(head+4)==previous
    try:walk(kernel,int(result['kernel_base'],16)+0x815c0,'NT5_v59_kernel_list')
    except (ValueError,AssertionError) as exc:map_errors.append('Kernel list incomplete: '+str(exc))
    phase=result.get('profile_workload_phase')
    if phase:
        try:
            mem=Memory(ram,phase['CR3']);peb=kernel.d(phase['EPROCESS']+0x1b0);assert mem.d(phase['TEB']+0x30)==peb
            walk(mem,mem.d(peb+12)+12,'Held_controlled_process_LDR')
        except (ValueError,AssertionError) as exc:map_errors.append('User list incomplete: '+str(exc))
    # These source-bound bases are also recorded by the independent v62 readers.
    for name,base in [('ntoskrnl.exe',0x80400000),('hal.dll',0x80062000),('kernel32.dll',0x7c570000),('ntdll.dll',0x77f80000)]:
        if not any(m['name']==name and m['base']==base for m in loaded):loaded.append(dict(name=name,base=base,size=None,kind='Prior_NT5_base_not_new_list_proof'))
    for item in loaded:
        name=item['name'];base=item['base']
        if not (R/'reports/performance-v62/active'/name).is_file():continue
        path=R/'reports/performance-v62/active'/name;pe=dependency('pefile').PE(str(path));pe.relocate_image(base)
        modules.append(dict(name=name,base=base,size=pe.OPTIONAL_HEADER.SizeOfImage,SHA256=sha(path),pe=pe,map_kind=item['kind']))
    rows=[];summaries=collections.defaultdict(lambda:collections.Counter())
    for g in p['groups']:
        for r in g['rows']:
            m=next((m for m in modules if m['base']<=r['pc']<m['base']+m['size']),None)
            module=m['name'] if m else 'UNATTRIBUTED';r=dict(r,module_by_address=module,RVA=r['pc']-m['base'] if m else None)
            r['canonical_source_opcode_prefix_matches']=m['pe'].get_data(r['RVA'],len(bytes.fromhex(r['bytes']))).hex()==r['bytes'] if m else None
            r['address_range_is_not_complete_mapping_lifetime_proof']=True;rows.append(r)
            s=summaries[module];s['attempts']+=r['attempts'];s['captured_real_UD']+=r['UD'];s['dispatch_debit']+=r['opcode_debit'];s['negative_debits']+=r['negative_dispatch_debits'];s['pending_or_inflight_rows']+=bool(r['pending'] or r['possible_inflight'])
    aggregates=collections.defaultdict(lambda:collections.Counter())
    for t in counts:
        s=aggregates[t['module']+':'+t['kind']];s['byte_matched_nonfault_dispatches']+=t['byte_matches'];s['mismatch']+=t['mismatch'];s['unreadable']+=t['unreadable'];s['context_overflow']+=t['overflow']
    phase=result.get('profile_workload_phase');controlled=[r for r in rows if phase and r['cr3']==phase['CR3'] and r['FS_base']==phase['TEB'] and r['cpl']==3 and r['phase'] in [1,2,3]]
    report=dict(status='OBSERVED_PRIVATE_WINDOWS_PROFILE',result_SHA256=sha(OUT/'result.json'),counter_SHA256=sha(OUT/'counters.json'),CPU=cpu,
        workload_complete=result['classification']=='PROFILE_COMPLETE',workload_failures=phase['values'][7] if phase else None,
        frozen_module_lists=loaded,module_list_errors=map_errors,
        candidate_counts=[t for t in counts if t['kind'] in ['candidate','export_entry']],target_aggregates=dict(aggregates),observed_opcode_aggregates=dict(summaries),
        captured_UD=sum(r['UD'] for r in rows),row_overflow=sum(g['overflow'] for g in p['groups']),unreadable_opcode_scans=sum(g['unreadable'] for g in p['groups']),
        target_counter_overflow=sum(t['overflow'] for t in counts),target_unreadable=sum(t['unreadable'] for t in counts),controlled_Ring3_phase_rows=len(controlled),
        controlled_Ring3_captured_UD=sum(r['UD'] for r in controlled),
        inclusive_return_costs_are_never_added_to_dispatch_or_helper_costs=True,exclusive_full_helper_cycles=None,Ready_Running_Waiting_intervals=None,
        KERNEL32_candidate_local_benefit_times_frequency_not_yet_certified=True,accumulated_gain=None,global_gain=None,
        unknown_or_zero_counts_are_not_proof_of_dead_code=True,HAL_INIT_bytes_are_not_permanent_space=True,
        source_image_mapping_lifetimes_fully_closed=False,production_promoted=False)
    report['target_ID_encoding']='The fixture wrote decimal digit strings into a hexadecimal ID field. These are opaque labels; analysis verifies the parsed label, PC and exact bytes against each original row. No counter index or address is inferred from ID.'
    dest=OUT/'analysis.json';assert not dest.exists();dest.write_text(json.dumps(report,indent=2));(OUT/'attributed-opcode-rows.json').write_text(json.dumps(rows,indent=2));(OUT/'all-target-counts.json').write_text(json.dumps(counts,indent=2))
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
