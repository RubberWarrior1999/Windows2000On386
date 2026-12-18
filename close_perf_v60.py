"""Consolidate finished observations and retain all open acceptance gates."""
import hashlib,json,zipfile
from perf_storage_v59 import R,OUT as OLD,sha,locked_read
OUT=R/'reports/performance-v60'
def main():
    cases=[]
    for mode in ['native-aligned','ntdll-trace']:
        case=OLD/'windows'/('v60-'+mode);p=json.loads((case/'persistence.json').read_text());result=json.loads((case/'result.json').read_text());cases.append(dict(mode=mode,case=str(case),binary_count=p['binary_count_before'],changes=p['changes'],load_PASS='END V59 COMBINED LOAD PASS' in p['logs'].get('/B59LOAD.TXT',''),apps_PASS='END V59 APPLICATIONS PASS' in p['logs'].get('/B59APP.TXT',''),logs=p['logs'],classification=result['classification'],sample_budget=result['elapsed_seconds'],clean_shutdown=False,CAS_manifest_SHA256=sha(OLD/('v60-'+mode+'-disk-CAS.json')),normal_shutdown_or_restart_certificate=False))
        cases[-1]['probe_classification']='PASS' if cases[-1]['load_PASS'] and cases[-1]['apps_PASS'] else 'EXPLICIT_FAILURE' if any('FAIL' in log for log in p['logs'].values()) else 'INCOMPLETE_WITHIN_OBSERVATION_BUDGET_NOT_FUNCTIONAL_FAILURE'
        cases[-1]['raw_extension_inventory_count']=p['binary_count_before'];cases[-1]['binary_count']=p['binary_count_before']-int('/PAGEFILE.SYS' in json.loads((case/'before-binaries.json').read_text()));cases[-1]['paging_file_changes']=[c for c in p['changes'] if c['path']=='/PAGEFILE.SYS'];cases[-1]['changes']=[c for c in p['changes'] if c['path']!='/PAGEFILE.SYS']
    protected=[]
    for p,expected in [(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'),(R/'reports/performance-v58/protected-am386-explorer/disk.img','832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'),(OLD/'windows/am386-combined-resume/vm/disk.img','62dafbd11bb16542c6d589bf570399fcd910b24121d9bb93a30aea63e7c8ca8f')]:
        with locked_read(p) as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
        assert actual==expected;protected.append(dict(path=str(p),SHA256=actual,unchanged=True))
    receipt=dict(status='V60_RESEARCH_NO_PROMOTION',cases=cases,protected=protected,all_binaries_scope='All allocated files with executable/component extensions in both Windows trees; CAB members and compressed recovery media are separate v59 inventories. Does not certify every dynamically mapped file or unallocated source.',concurrent_diagnostic_runs_not_AB=True,space=dict(potential=24,certified=0,assigned=0,reused=0),full_clean_shutdown_cycles=False,production_promoted=False,Strict_modified=False,ISO_modified=False)
    (OUT/'continuation-result.json').write_text(json.dumps(receipt,indent=2));print(json.dumps(cases,indent=2))
if __name__=='__main__':main()
