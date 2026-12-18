"""Counts, first-failure evidence and explicit rejection of unretired clocks."""
import argparse,collections,json
from perf_storage_v59 import R,OUT as STORE,sha
from perf_storage_objects_v59 import Memory

def qualify_UD(profile):
    rows=[r for g in profile['groups'] for r in g['rows']];total=profile['v64']['UD_total'];unattributed=profile['v64']['UD_unattributed'];sum_rows=sum(r['UD'] for r in rows)
    return dict(independent_internal_vector6_deliveries=total,attributed_row_deliveries=sum_rows,unattributed=unattributed,row_overflow=sum(g['overflow'] for g in profile['groups']),complete_in_this_capture=total==sum_rows and unattributed==0 and not any(g['overflow'] for g in profile['groups']),opcode_read_diagnostics_are_not_deliveries=True,scope='Internal vector6 callbacks at exception entry, not opcode matches and not a count of completed handler returns.')

def effective_boundary_clock(instruction_start_tsc,start_cycles,current_cycles):
    debit=start_cycles-current_cycles
    if debit<0:raise ValueError('Reset/refill epoch must be handled separately')
    return instruction_start_tsc+debit

def analyze(trial):
    folder=R/'reports/performance-v64'/('profile-workload' if trial==1 else 'profile-workload-r2');case=STORE/'windows'/('v64-profile-b'+str(trial));result=json.loads((folder/'result.json').read_text());p=json.loads((folder/'counters.json').read_text());assert result['classification']=='PROFILE_COMPLETE' and result['stopped_snapshot']
    disk=json.loads((case/'result.json').read_text());assert 'V64 FINAL PASS' in disk['log'] and result['profile_workload_phase']['values'][7]==0
    targets=json.loads((folder/'targets.json').read_text());byid={x['id']:x for x in targets};observed={}
    for g in p['groups']:
        for t in g['targets']:
            assert t['id'] in byid and t['id'] not in observed and t['pc']==byid[t['id']]['pc'] and t['bytes']==byid[t['id']]['bytes'];observed[t['id']]=t
            assert sum(x['hits'] for x in t['contexts'])==t['byte_matches'] and t['overflow']==0
    assert len(observed)==1496
    pairs=[dict(site_RVA=targets[n]['RVA'],selected_entries=observed[n]['byte_matches'],helper_entries=observed[n+2]['byte_matches']) for n in range(0,1491,3)];assert all(x['selected_entries']==x['helper_entries'] for x in pairs)
    # Only the installed workload and its generated resource are intentional changes.
    build=json.loads((folder/'build.json').read_text());changed=disk['binary_drift'];startup=next(x for x in changed if x.endswith('/B43PROBE.EXE'));assert disk['after'][startup]==build['exe_sha256'];unexpected=sorted(set(changed)-{startup,'/P64RES.EXE'});assert not unexpected
    audit=json.loads((R/'reports/performance-v64/hot-audit.json').read_text());sample=p['v64']['guard_samples'][4]
    ram=(folder/'guest-ram.bin').read_bytes();kernel=Memory(ram,int(result['CR3'],16));mapped=[x for x in result['processes'] if sample[8] and kernel.d(int(x['eprocess'],16)+0x18)==sample[8]]
    traces=[]
    for index,t in enumerate(p['v64']['helper_traces']):
        config=json.loads((R/'reports/performance-v64'/('profiler' if trial==1 else 'profiler-r2')/'contract.json').read_text())['hot_ranges'][index]
        closed=t['entries']==t['complete_fast']+t['complete_fallback'] and t['entries']==t['entry_jumps'] and not t['censored'] and not t['negative_debits'] and not t['ownership_unavailable']
        traces.append(dict(t,site_RVA=config['site']-0x80400000,helper_RVA=config['begin']-0x80400000,entry_jump_and_body_dispatch_debits_do_not_overlap=True,completed_frame_accounting_closed=closed,
            raw_inclusive_clock_qualified=False,raw_inclusive_less_than_dispatch=t['inclusive_model_ticks']<t['completed_body_debit'],full_fallback_handler_cost=None,full_PIT_Windows_cost=None))
    opcode_rows=[r for g in p['groups'] for r in g['rows']];hot_rows=[r for r in opcode_rows if r['pc']==0x80453dcd]
    result_data=dict(trial=trial,functional_workload_PASS=True,fixture_API_cases=dict(resources=8,SD_conversions=32,DIB_formats=6,token_queries=128,Interlocked_calls=512),unexpected_executable_drift=unexpected,files_before=len(disk['before']),files_after=len(disk['after']),UD=qualify_UD(p),context_slots_exhausted=sum(t['overflow'] for t in observed.values()),
        passive_read_failures=p['v64']['read_failure_reasons'],passive_read_failure_scope='All p34 readers: opcode scans, phase, attribution and targets. Not a one-to-one classification of missing opcode events.',
        hot_first_failure=dict(EA=sample[7],PDE_value=sample[0],masked_PDE_value=sample[2],CR3=sample[8],guard_PC=sample[9],guard_reason=audit['hot_helper']['guards'][4]['reason'],current_processes_with_that_CR3=mapped,historical_process_generation_certified=False,lower_memory_manager_cause_not_closed=True),
        guard_counts=p['v64']['guard_taken'],all_nonzero_guard_samples=[dict(index=i,reason=audit['hot_helper']['guards'][i]['reason'],sample=s) for i,s in enumerate(p['v64']['guard_samples']) if p['v64']['guard_taken'][i]],
        helper_traces=traces,hot_UD_deliveries=sum(r['UD'] for r in hot_rows),hot_UD_dispatch_debits=sum(r['opcode_debit'] for r in hot_rows),
        semantic_operation_count_from_helpers_plus_UD_not_claimed=True,first_fallback_and_following_UD_may_be_same_operation=True,UD_retries_and_CAS_loop_iterations_not_API_calls=True,
        branch_and_helper_visits_counted_once=sum(x['helper_entries'] for x in pairs),executed_helper_entries=sum(x['helper_entries']>0 for x in pairs),
        raw_inclusive_timestamp_scope='The hook runs before cpu_bus_retire. TSC may be partly advanced by memory grants and does not include unretired final opcode cycles. Reject for inclusive costs; do not add raw debit to TSC.',
        caller_generation_and_module_epochs_closed=False,whole_OS_performance_measured=False,production_promoted=False)
    if trial==2:
        q=p['v64'];callers=q['callers'];assert q['caller_overflow']==0
        phase=result['profile_workload_phase'];controlled=[r for r in callers if r['CR3']==phase['CR3'] and r['FS_base']==phase['TEB']]
        result_data.update(caller_rows=callers,caller_unreadable=q['caller_unreadable'],caller_overflow=q['caller_overflow'],controlled_fixture_caller_rows=controlled,
            controlled_fixture_UD=sum(x['hits'] for x in controlled),caller_counts_are_UD_deliveries_not_unique_API_calls=True)
        assert len(controlled)==2 and sorted(x['hits'] for x in controlled)==[256,256] and {x['kind'] for x in controlled}=={1,2}
    target=folder/'analysis-v64.json';assert not target.exists();target.write_text(json.dumps(result_data,indent=2));print('V64_WINDOWS_PROFILE',trial,'UD',result_data['UD'],'hot failure',hex(sample[7]),'process now',[x['name'] for x in mapped])
    return result_data

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('trial',type=int,choices=[1,2]);analyze(a.parse_args().trial)
