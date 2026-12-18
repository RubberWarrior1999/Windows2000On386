"""Audit saved, owned Windows trials without treating damaged text as a pass.

RAM rows are admitted only with content identities and agreement of every intact
text row. They do not repair the guest file or certify its I/O path.
"""
import collections
import hashlib
import json
import re
import statistics
import sys

from perf_storage_v59 import R, OUT as STORE, sha

OUT = R / 'reports/performance-v65'
ROW_KEYS = set('level rep order slot variant n count ms qpc cpu100'.split())
ORDERS = ((0, 0, 0, 0), (0, 1, 1, 0), (1, 0, 0, 1))


def source_image_checks_pass(checks):
    return (len(checks)==2 and {x['section'] for x in checks}=={'.text','.rdata'}
            and all(x['source_matches'] for x in checks))


def fields(line):
    words = line.split()
    if len(words) < 3 or len(words) % 2 != 1:
        raise ValueError('invalid field count')
    result = {}
    for key, value in zip(words[1::2], words[2::2]):
        if key in result or not re.fullmatch('[0-9a-fA-F]{1,16}', value):
            raise ValueError('duplicate field or malformed hexadecimal value')
        result[key] = int(value, 16)
    return result


def text_rows(log):
    valid, damaged = [], []
    for number, line in enumerate(log.splitlines(), 1):
        if not line.startswith('ROW '):
            continue
        try:
            row = fields(line)
            if set(row) != ROW_KEYS:
                raise ValueError('unexpected row schema')
            valid.append(row)
        except ValueError as error:
            damaged.append(dict(line=number, reason=str(error),
                                text_SHA256=hashlib.sha256(line.encode()).hexdigest()))
    return valid, damaged


def validate_rows(rows):
    errors, keys, groups = [], set(), collections.defaultdict(list)
    if len(rows) != 108:
        errors.append('INCOMPLETE_ROW_COUNT')
    for row in rows:
        if set(row) != ROW_KEYS or any(type(v) is not int or v < 0 for v in row.values()):
            errors.append('BAD_ROW_SCHEMA'); continue
        lev, rep, order, slot = (row[k] for k in ('level', 'rep', 'order', 'slot'))
        if not (lev in range(3) and rep in range(3) and order in range(3) and slot in range(4)):
            errors.append('OUT_OF_RANGE_ROW'); continue
        key = (lev, rep, order, slot)
        if key in keys:
            errors.append('DUPLICATE_ROW')
        keys.add(key)
        if row['variant'] != ORDERS[order][slot] or row['n'] != (64, 256, 1024)[lev]:
            errors.append('WRONG_ORDER_OR_LOAD')
        if row['count'] != row['n'] or row['qpc'] >= 2**63:
            errors.append('BAD_COUNT_OR_NONMONOTONIC_CLOCK')
        groups[(lev, rep, order)].append(row)
    expected = {(a, b, c, d) for a in range(3) for b in range(3)
                for c in range(3) for d in range(4)}
    if keys != expected:
        errors.append('INCOMPLETE_OR_EXTRA_GROUPS')
    observations = []
    if not errors:
        for (lev, rep, order), group in sorted(groups.items()):
            group.sort(key=lambda x: x['slot'])
            ticks = [x['qpc'] for x in group]
            delta = (ticks[0] + ticks[3] - ticks[1] - ticks[2]) / (2 * group[0]['n'])
            if order == 2:
                delta = -delta
            observations.append(dict(level=lev, rep=rep, order=order, n=group[0]['n'],
                                     ticks_saved_per_operation=delta, AA=order == 0))
    return sorted(set(errors)), observations


def level_summary(observations, hz, measurement_errors, cpu_hz=40000000):
    results = []
    for lev in range(3):
        cohort = [x for x in observations if x['level'] == lev]
        aa = [abs(x['ticks_saved_per_operation']) for x in cohort if x['AA']]
        savings = [x['ticks_saved_per_operation'] for x in cohort if not x['AA']]
        noise = max(aa) if len(aa) == 3 else None
        resolution = 2 / (64, 256, 1024)[lev]
        qualified = bool(not measurement_errors and len(savings) == 6 and noise is not None
                         and min(savings) > noise + resolution)
        median = statistics.median(savings) if savings else None
        results.append(dict(level=lev, operations_per_slot=(64, 256, 1024)[lev],
            balanced_pairs=len(savings), AA_pairs=len(aa), maximum_AA_noise_ticks_per_operation=noise,
            two_tick_resolution_per_operation=resolution, savings_ticks_per_operation=savings,
            median_observed_elapsed_saving_ns=median * 1e9 / hz if hz and median is not None else None,
            elapsed_model_cycle_equivalent_at_profile_hz=median * cpu_hz / hz if hz and median is not None else None,
            exclusive_CPU_cycles=None, exceeds_AA_noise_in_every_pair=qualified,
            full_integration_or_stability_qualified=False))
    return results


def analyze(trial, revision=False):
    generation='r3' if revision=='r3' else 'r2' if revision else 'original'
    folder = (OUT / ('revision-'+generation) if revision else OUT) / 'windows' / ('b' + str(trial))
    case = STORE / 'windows' / (('v65'+generation+'-consumer-b' if revision else 'v65-consumer-b') + str(trial))
    guest = json.loads((case / 'result.json').read_text())
    recovery = json.loads((folder / 'RAM-recovery.json').read_text())
    build = json.loads((folder / 'build.json').read_text())
    profile = json.loads((folder / 'counters.json').read_text())
    extra = json.loads((folder / 'extra-logs.json').read_text())
    # Recheck the actual streams, not only a previous successful receipt.
    for path, expected in [(folder / 'guest-ram.bin', recovery['RAM_SHA256']),
                           (case / 'PAGEFILE.raw', recovery['PAGEFILE_SHA256']),
                           (folder / 'profile.exe', recovery['exe_SHA256'])]:
        if sha(path) != expected:
            raise ValueError('source identity mismatch: ' + str(path))
    if recovery['process_identity'] != guest['result']['profile_workload_phase']:
        raise ValueError('process identity mismatch')
    if recovery['exe_SHA256'] != build['exe_sha256']:
        raise ValueError('payload build mismatch')
    if not (recovery['private_native_bytes_match'] and recovery['KERNEL32_original_17_bytes_match']
            and source_image_checks_pass(recovery['rdata_checks'])):
        raise ValueError('live code or constants mismatch')
    rows = recovery['rows']; row_errors, pairs = validate_rows(rows)
    valid_text, damaged = text_rows(guest['log'])
    by_key = {(r['level'], r['rep'], r['order'], r['slot']): r for r in rows}
    text_keys = [(r['level'], r['rep'], r['order'], r['slot']) for r in valid_text]
    disagreements = [key for key, row in zip(text_keys, valid_text) if by_key.get(key) != row]
    if len(text_keys) != len(set(text_keys)):
        row_errors.append('DUPLICATE_TEXT_ROW')
    if disagreements:
        row_errors.append('TEXT_RAM_DISAGREEMENT')
    clocks = [fields(x) for x in guest['log'].splitlines() if x.startswith('CLOCK ')]
    clock = clocks[0] if len(clocks) == 1 else {}
    pit = extra['/B63PIT.TXT']
    pit_results = [fields(x) for x in pit.splitlines() if x.startswith('RESULT ')]
    pit_freqs = [int(x.split()[1], 16) for x in pit.splitlines() if x.startswith('FREQUENCY ')]
    if (len(pit_results) != 1 or pit_results[0].get('valid', 0) < 32
            or pit_results[0].get('violations', 1) != 0 or len(pit_freqs) != 1
            or 'V63 PIT CALIBRATION PASS' not in pit or clock.get('hz', 0) <= 0
            or clock.get('hz') != pit_freqs[0]):
        row_errors.append('CLOCK_NOT_QUALIFIED')
    actual = profile['actual_CPU']
    expected=json.loads((case/'profile-config.json').read_text()) if (case/'profile-config.json').exists() else dict(family='am386dx',hz=40000000,expected_bus_hz=40000000)
    if actual.get('family') != expected['family'] or actual.get('hz') != expected['hz'] or abs(actual.get('bus_hz',0)-expected['expected_bus_hz'])>1:
        row_errors.append('UNEXPECTED_ACTUAL_CPU')
    core_drift = [p for p in guest['binary_drift'] if '/SYSTEM32/' in p.upper()]
    if core_drift:
        row_errors.append('SYSTEM_BINARY_DRIFT')
    values = recovery['variables']
    phase_values=guest['result']['profile_workload_phase']['values']
    functional = (values['failures'] == 0 and phase_values[1] == 0x65d00d and phase_values[7] == 0)
    if not functional:
        row_errors.append('FUNCTIONAL_NOT_PASS')
    cr3 = recovery['process_identity']['CR3']
    targets = [t for g in profile['groups'] for t in g['targets']]
    def hits(target_id):
        matches = [t for t in targets if t['id'] == target_id]
        if len(matches) != 1:
            raise ValueError('missing or duplicate source-qualified observer target')
        t = matches[0]
        if t['overflow'] or t['unreadable']:
            raise ValueError('incomplete target observer')
        return sum(x['hits'] for x in t['contexts'] if x['CR3'] == cr3)
    counts = dict(completed_A=values['completed_A'], completed_B=values['completed_B'],
                  observed_original_entries=hits(0), observed_native_entries=hits(1),
                  observed_common_epilogues=hits(2),
                  scope='application completion counters and source-matched epilogue counts; not per-call return pairing')
    if (counts['completed_A'] != counts['observed_original_entries']
            or counts['completed_B'] != counts['observed_native_entries']
            or counts['completed_A'] + counts['completed_B'] != counts['observed_common_epilogues']):
        row_errors.append('OWNED_COMPLETION_ACCOUNTING_MISMATCH')
    log_damage = bool(damaged or len(valid_text) != len(rows))
    repairs = [fields(x) for x in guest['log'].splitlines() if x.startswith('RECOVERY ')]
    recovery_cases_pass = bool(revision and len(repairs) == 4
        and {(x.get('variant'), x.get('mode')) for x in repairs} == {(a,b) for a in range(2) for b in [1,2]}
        and all(x.get('faults') == 1 and x.get('counter') == build.get('recovery_expected_counter',1)
                and x.get('eip') == 0x42000000 + (0xd570 if x['mode'] == 1 else 0xd573) for x in repairs))
    if revision and not recovery_cases_pass:
        row_errors.append('TRANSPARENT_RECOVERY_CASES_NOT_PASS')
    differences={}
    if generation=='r3' and recovery_cases_pass:
        by_case={(x['variant'],x['mode']):x for x in repairs}
        differences=dict(first_read_fault_EAX_differs=by_case[0,1]['eax']!=by_case[1,1]['eax'],
            second_read_fault_CF_differs=(by_case[0,2]['flags']&1)!=(by_case[1,2]['flags']&1),
            scope='Observed transient contexts under the private transparent handler only')
        if not differences['first_read_fault_EAX_differs'] or not differences['second_read_fault_CF_differs']:
            row_errors.append('INTENDED_TRANSIENT_CONTEXT_DIFFERENCES_NOT_OBSERVED')
    result = dict(schema='W2K-v65-owned-trial-audit-r2', trial=trial, revision=generation,
        scope='private source-bound CRYPT32 consumer copy; system DLL remains original',
        functional_fixture_checks_observed_PASS=functional, functional_public_DLL_certified=False,
        functional_evidence='source-qualified RAM failures counter and completed phase marker',
        text_PASS_trailer_present='V65 LAB PASS' in guest['log'],
        measurement_errors=sorted(set(row_errors)), actual_CPU=actual, clock=clock,
        PIT=pit_results[0] if len(pit_results) == 1 else None,
        row_source='source-qualified final owned RAM', recovered_rows=len(rows), intact_text_rows=len(valid_text),
        damaged_text_rows=damaged, intact_text_rows_agree_with_RAM=not disagreements,
        log_file_integrity_qualified=not log_damage, guest_IO_stability_qualified=False,
        negative_results=['DAMAGED_GUEST_TEXT_LOG'] if log_damage else [],
        completed=counts, process_identity=recovery['process_identity'],
        per_level=level_summary(pairs, clock.get('hz'), row_errors,actual.get('hz',0)), pairs=pairs,
        observed_balanced_elapsed_difference_ticks=sum(2*x['n']*x['ticks_saved_per_operation'] for x in pairs if not x['AA']),
        accumulated_exclusive_CPU_cycles_saved=None,
        row_stream_SHA256=sha(folder / 'rows-recovered.bin'), core_binary_drift=core_drift,
        normal_and_exception_equivalence_distinct=True,
        recovery_cases=repairs, transparent_read_fault_recovery_cases_PASS=recovery_cases_pass,
        temporary_fault_context_differences=differences,
        scheduling_profile=build.get('scheduling_profile', 'normal inherited priority'),
        tested=['normal boundaries and both branches', 'two threads 512 increments each',
                'private COW mapping isolation', 'cross-page parent-field read',
                'one-shot data guard exception', 'hardware execute breakpoint at entry',
                'read-only counter denied in separate child'] + (['two post-increment read faults repaired and retried without double increment'] if recovery_cases_pass else []),
        not_certified=([] if recovery_cases_pass else ['transparent recovery after a later read fault in real Windows']) + [
                       'all intermediate debugger observers', 'stack guards and removed stack writes',
                       'general public object ownership and lifetime', 'prolonged OS stability',
                       'exact atomic linearization histories under contention'],
        costs_not_separately_identified=['argument preparation', 'CALL/RET', '#UD handling', 'atomic RMW'],
        clean_shutdown=guest['clean_shutdown'], real_hardware_measurement=False,
        global_Windows_speedup=None, system_DLLs_integrated=0, production_promoted=False,
        inputs={str(p.relative_to(R)): sha(p) for p in [folder / 'RAM-recovery.json',
                folder / 'build.json', folder / 'counters.json', folder / 'extra-logs.json', case / 'result.json']},
        analyzer_SHA256=sha(__file__))
    (folder / 'analysis-r2.json').write_text(json.dumps(result, indent=2))
    print('V65_R2', trial, 'RAM', len(rows), 'intact text', len(valid_text),
          'errors', result['measurement_errors'], 'log integrity', not log_damage,
          'AA qualified levels', [x['level'] for x in result['per_level'] if x['exceeds_AA_noise_in_every_pair']])
    return result


if __name__ == '__main__':
    analyze(int(sys.argv[1]), revision='r3' if '--r3' in sys.argv else '--r2' in sys.argv)
