"""Reopen debug-only rejects without waiving functional/security blockers."""
import json
import validate_boolean_candidates_v45 as v
R=v.R;O=R/'reports/maxperf-v54'
def main():
    O.mkdir(exist_ok=True);rows=[]
    for c in v.candidates():
        rows.append(dict(catalog='seven-boolean-proposals',module=c['module'],id=c['id'],rva=c['rva'],
            endpoint_proof=c['proof'],theoretical_bytes=c['bytes_saved'],
            debug_only_blocker_waived=True,accepted=False,
            remaining=['Complete layout/entry/reference closure','Retarget branches and any affected relocations','Fault recovery and ABI','Per-CPU whole-block cost','Windows validation'],
            scope='Seven proposals include overlapping windows; do not count recovered bytes twice.'))
    synthesis=json.loads((R/'reports/lea-sequences-v53/synthesis.json').read_text())
    costs=json.loads((R/'reports/lea-sequences-v53/costs/results.json').read_text())['results']
    for f in synthesis['families']:
        for a in f['alternatives']:
            if a['strict_proved']:continue
            rows.append(dict(catalog='LEA-semantic-sequences',family=f['family'],old=f['old'],new=a['new'],
                endpoint_proof=a['endpoint_proved'],debug_only_blocker_waived=True,accepted=False,
                measured=[x for x in costs if x['name']==f['family'] and x['new']==a['new']],
                theoretical_bytes=a['theoretical_bytes_saved'],
                remaining=['Real executable site and all entries','Relocation and continuation map','Functional fault resume','CPU profitability','Windows stability'],
                actual_bytes_recovered=0))
    permanent=[
      dict(family='XCHG replacement for InterlockedExchange',decision='KEEP_REJECTED',reason='Previous memory/permission/COW regression; new debug policy does not waive it.',evidence='reports/exchange-v44/regression.json'),
      dict(family='LEA32 address67 raw PE sightings',decision='KEEP_REJECTED',reason='39 unrooted raw decodes, many metadata/relocations; no executable precondition proof.',evidence='reports/lea32-address-v51/real-sites.json'),
      dict(family='Legacy KERNEL address-size LEA32',decision='KEEP_REJECTED',reason='Two same-size encoding failures; three real sites have symbolic path counterexamples.',evidence='reports/lea32-address-v51/legacy-paths.json'),
      dict(family='MOV r16 -> MOVZX/MOVSX with unconstrained upper half',decision='KEEP_REJECTED',reason='Functional upper-register difference. Only proved contexts may be reconsidered.',evidence='reports/operand-prefix-v48/MOV-validation/all.json'),
      dict(family='LEA absolute -> C7 immediate on Am386',decision='KEEP_ORIGINAL',reason='Same-size model timing loses about2 cycles; the relaxed debug rule does not improve cost.',evidence='reports/lea-mov-v52/costs/results.json'),
      dict(family='BSWAP helper fusion/reintegration',decision='REOPEN_REQUIRES_CONCRETE_SITE',reason='Only boundary-only rejections reopen; preserve helper ABI/flags/stack fault behavior and code-entry proof. No blanket promotion.'),
      dict(family='XADD/CMPXCHG simplification',decision='FUNCTIONAL_ATOMIC_GATES_RETAINED',reason='No change without operation-specific old-value/flags/LOCK/order, contention, permissions/COW and no-386-WP proofs. Prior Ring3/UP proofs do not authorize Ring0/SMP.'),
      dict(family='De Morgan, absorption, idempotence, distributivity',decision='REOPEN_IF_ENDPOINT_AND_LIVENESS_PROVED',reason='Boundary-only failures waived; full live registers/flags, memory operations and every reachable precondition remain mandatory.')]
    v.dump(O/'reclassification.json',dict(status='RECLASSIFIED_NOT_AUTO_APPROVED',candidates=rows,retained_rejections=permanent,
        instruction_boundary_only_rejections_reopened=sum(r['debug_only_blocker_waived'] for r in rows),
        production_approved=0,existing_ISO_changes=0,
        frequency_profiles='No Windows execution-frequency profile is available; no whole-OS gain is inferred from static counts or PIT microbenchmarks.'))
    print('MAXPERF RECLASSIFIED',len(rows),'candidates;',len(permanent),'functional/cost gate families',flush=True)
if __name__=='__main__':main()
