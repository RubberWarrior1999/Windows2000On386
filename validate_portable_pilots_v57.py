"""Validate read-only local pilots before refreshing portable research copies."""
import performance_v57 as p
import portable_division_audit_v57 as division
import portable_permutation_audit_v57 as permutations
import portable_permutations_v57

def main():
    tests=['generic-method-tests.json','permutation-method-tests.json','generic-audit-regressions/tests.json','permutation-audit-regressions/tests.json']
    for name in tests:assert p.read(p.O/name)['status']=='PASS'
    rows=[]
    for path in sorted((p.O/'pilots').glob('*-division.json')):
        first=p.read(path);second_path=path.with_name(path.name.replace('-division.json','-permutations.json'));second=p.read(second_path)
        assert first['sha256']==second['sha256']==p.sha(first['binary'])
        assert first['engine_sha256']==p.sha(division.__file__) and second['engine_sha256']==p.sha(permutations.__file__)
        assert first['production_approved']==second['integration_approvals']==second['certified_free_bytes']==second['reused_bytes']==0
        rows.append(dict(project=path.name.removesuffix('-division.json'),binary=first['binary'],sha256=first['sha256'],
            divisions=first['counts'].get('div',0)+first['counts'].get('idiv',0),division_discoveries=len(first['candidates']),permutation_discoveries=len(second['candidates']),
            division_report=str(path),permutation_report=str(second_path),read_only=True))
    assert len(rows)==7
    p.dump(p.O/'portable-pilot-validation.json',dict(status='PASS',read_only=True,pilots=rows,tests=[dict(path=str(p.O/name),sha256=p.sha(p.O/name)) for name in tests],
        prototype_binary_changes=0,source_offsets_transferred=0,CPU_costs_transferred=0,integration_permissions_transferred=0,
        known_engine_exclusion=p.read(p.O/'generic-method-tests.json')['engine_exclusions']))
    print('PORTABLE READ-ONLY PILOTS PASS',len(rows),sum(x['divisions'] for x in rows),'divisions;',sum(x['division_discoveries'] for x in rows),'DIV discoveries;',sum(x['permutation_discoveries'] for x in rows),'permutation discoveries')
if __name__=='__main__':main()
