"""Fail closed on incomplete, instrumented, or inconsistent private A/A/B/A logs."""
import json
import re
import statistics
from pathlib import Path


def fields(line, prefix):
    assert line.startswith(prefix)
    tokens = line[len(prefix):].split()
    assert len(tokens) % 2 == 0
    result = {}
    for key, value in zip(tokens[::2], tokens[1::2]):
        assert key not in result, 'Duplicate log field'
        result[key] = value if key == 'variant' else int(value, 16)
    return result


def analyze(log, child_log, launcher_log):
    assert 'V62 R7 KERNEL32 AABA BEGIN' in log and 'V62 R7 AABA PASS' in log, 'Incomplete pilot'
    assert 'FAIL' not in log and 'ERROR ' not in log and 'NONMONOTONIC' not in log
    assert 'CHILD ORIGINAL BYTES PASS' in child_log and 'FAIL' not in child_log
    assert 'V62 LAUNCHER COMPLETE' in launcher_log
    exits = re.findall(r'PID ([0-9a-f]{8}) WAIT ([0-9a-f]{8}) EXIT ([0-9a-f]{8})', launcher_log)
    assert len(exits) == 1 and exits[0][1:] == ('00000000', '00000000')
    clock = []; counts = []; timed = []; bp = []; db = []; restored = []
    for line in log.splitlines():
        if line.startswith('CLOCK '):
            clock.append(fields(line, 'CLOCK '))
        elif line.startswith('COUNT '):
            counts.append(fields(line, 'COUNT '))
        elif line.startswith('TIMING '):
            timed.append(fields(line, 'TIMING '))
        elif line.startswith('FIRST_BP_GPR_EIP_EFLAGS '):
            bp.append([int(v, 16) for v in line.split()[1:]])
        elif line.startswith('FIRST_DB_GPR_EIP_EFLAGS '):
            db.append([int(v, 16) for v in line.split()[1:]])
        elif line.startswith('RESTORED '):
            restored.append(fields(line, 'RESTORED '))
    assert len(clock) == 1 and clock[0]['qpc_hz'] > 0
    assert clock[0]['empty_pair_min'] <= clock[0]['empty_pair_max']
    assert len(counts) == len(timed) == len(bp) == len(db) == 4
    assert restored == [dict(original_bytes=1, failures=0)]
    sites = set()
    for phase, (count, timing, before, after) in enumerate(zip(counts, timed, bp, db)):
        assert count['phase'] == timing['phase'] == phase
        assert count['cases'] == 2 and timing['cases'] == 8
        assert count['bp'] == count['db'] and count['bp'] > 0
        assert count['pending'] == count['failures'] == timing['failures'] == 0
        assert timing['variant'] == ('B' if phase == 2 else 'A')
        assert timing['breakpoints_during_timing'] == 0, 'Instrumented timing is ineligible'
        assert timing['qpc'] > 0
        assert len(before) == len(after) == 10
        first_length = 2 if phase == 2 else 3
        site = after[8] - first_length
        assert before[8] in (site, site+1), 'Unexpected breakpoint context address'
        sites.add(site)
        # The counted first instructions change ESI and arithmetic flags only.
        assert all(before[r] == after[r] for r in (0, 1, 2, 3, 4, 5, 7)), 'GPR or ESP corruption'
        expected_esi = (-before[6]) & 0xffffffff if phase == 2 else before[6] & 3
        assert after[6] == expected_esi
    assert len(sites) == 1, 'Site changed between phases'
    baseline = [r['qpc'] for r in timed if r['variant'] == 'A']
    b = timed[2]['qpc']; median = statistics.median(baseline)
    for row in timed:
        row['qpc_seconds'] = row['qpc']/clock[0]['qpc_hz']
        if 'thread_kernel_100ns' in row and 'thread_user_100ns' in row:
            row['thread_CPU_seconds'] = (row['thread_kernel_100ns']+row['thread_user_100ns'])/10000000
    return dict(status='PRIVATE_AABA_COMPLETE_GLOBAL_CONTRACTS_OPEN',
        phase_order=['A', 'A', 'B', 'A'], clock=clock[0], counted_batches=counts,
        timed_batches=timed, counted_first_BP_contexts=bp, counted_first_DB_contexts=db,
        observed_site_VA=hex(next(iter(sites))),
        observed_KERNEL32_base_VA=hex(next(iter(sites))-0x36371),
        baseline_qpc_median=median, baseline_qpc_range=[min(baseline), max(baseline)],
        baseline_relative_span=(max(baseline)-min(baseline))/median,
        B_over_A_median=b/median, B_over_last_A=b/timed[3]['qpc'],
        B_below_all_A_batches=b < min(baseline),
        timed_breakpoints=0, windows_API_cases_timed=32,
        counted_cases=8, counts_extrapolated_to_timed_cases=False,
        thread_and_process_times_unit='100 ns', qpc_unit='guest QPC ticks, not CPU cycles',
        interpretation='One B batch in one boot; no reproducible Windows speedup claim, regardless of the ratio. Counts belong only to the two-case instrumented passes.',
        child_COW_isolation=True, original_bytes_restored=True,
        global_indirect_entries_closed=False, code_observers_closed=False,
        full_TF_RF_DR6_DR7_contract_closed=False, long_stability_certified=False,
        Windows_system_speedup_measured=False, production_promoted=False)


def main():
    from perf_storage_v59 import R, OUT as STORE, sha
    out = R/'reports/performance-v62/continuation-r7'
    case = STORE/'windows/v62-pilots-r7'
    raw = case/'timing.json'
    record = json.loads(raw.read_text())
    assert not record['unexpected_binary_drift']
    runtime = json.loads((case/'result.json').read_text())
    assert runtime.get('stopped_snapshot') and runtime.get('bugcheck', ['0x0'])[0] == '0x0'
    logs = record['logs']
    result = analyze(logs['/B62KT.TXT'], logs['/B62KC.TXT'], logs['/B62WR.TXT'])
    result.update(raw_receipt_SHA256=sha(raw),
                  runtime_SHA256=sha(case/'result.json'),
                  build_SHA256=sha(out/'kernel32-build.json'))
    target = out/'timing-analysis.json'; assert not target.exists()
    target.write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in ['status', 'observed_site_VA',
          'baseline_qpc_range', 'baseline_relative_span', 'B_over_A_median',
          'timed_breakpoints', 'counted_batches']}, indent=2))


if __name__ == '__main__':
    main()
