"""Close the owned run, preserve evidence, verify references and issue report."""
import sys,ctypes as C,ctypes.wintypes as W,csv,io
from v66_common import *

def protected():
    from disk_delta_v66 import locked
    rows=[]
    for path,expected in [(MASTER,EXPECTED),(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e')]:
        with locked(path) as file:actual=hashlib.file_digest(file,'sha256').hexdigest()
        rows.append(dict(path=str(path),bytes=path.stat().st_size,expected_SHA256=expected,actual_SHA256=actual,matched=actual==expected))
    save('preservation-final.json',dict(epoch=time.time(),files=rows,all_protected_hashes_match=all(r['matched'] for r in rows),Strict_preservation='No Strict binary or native CPU profile was a write target; this is not a new whole-directory hash certificate'))
    assert all(r['matched'] for r in rows);print('Protected RAW and ISO stream hashes match',flush=True)

def main():
    label='v66-native-Time-r4';assert read(R/'reports'/label/'host-close.json')['process_exited'];sys.argv=['analyze_time_cases_v66.py','--revision','r4'];import analyze_time_cases_v66 as A;A.main()
    from fat_owners_v66 import AuditFAT,audit
    fs=AuditFAT(PRIVATE)
    try:allocation=audit(fs)
    finally:fs.close()
    save('boot/final-private-allocation.json',allocation)
    from disk_delta_v66 import archive,verify
    final=O/'boot/private-native-Time-r4-completed.delta.gz'
    if not final.exists():archive('private-native-Time-r4-completed')
    else:assert verify(final)==read(final.with_suffix('.json'))['target_sha256']
    latest=read(O/'Windows/native-Time-r4/native-results.json');case=latest['cases'][0];local_ok=case['qualified_component_test'] and not allocation['overlaps'];config=[]
    for path in [PRIVATE.parent/'86box.cfg',PRIVATE.parent/'nvr/asus386.nvr']:
        raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest();cas=O/'source-objects'/(digest+'.bin')
        if cas.exists():assert cas.read_bytes()==raw
        else:cas.write_bytes(raw)
        config.append(dict(path=str(path),SHA256=digest,bytes=len(raw),CAS=str(cas)))
    save('boot/final-vm-manifest.json',dict(files=config,private_logical_bytes=PRIVATE.stat().st_size,final_delta=str(final),native_lifecycle=latest['lifecycle'],full_OS_deployment_admitted=False))
    seeds=[];offsets=[]
    for name in ['365-exact14','100-exact24']:
        data=read(O/f'arithmetic/{name}.json');source=Path(data['source']);assert sha(source)==data['source_sha256'];raw=source.read_bytes();assert raw[data['file_offset']:data['file_offset']+len(bytes.fromhex(data['old']))]==bytes.fromhex(data['old']);measurement=read(O/('arithmetic/365-PIT-results.json' if name.startswith('365') else 'arithmetic/100-PIT-results.json'));seed=dict(identity=dict(image_SHA256=data['source_sha256'],RVA=data['RVA'],mode=32),old=data['old'],new=data['new'],bytes=data['bytes'],proofs=data['proofs'],costs=measurement['CPU_summary'],original_retained=True,excluded_from_new_candidate_budget=True,OS_integration_admitted=False);seeds.append(seed);offsets.append(dict(module='MSVCRT.DLL' if name.startswith('365') else 'NTDLL.DLL',image_SHA256=data['source_sha256'],RVA=hex(data['RVA']),file_offset=hex(data['file_offset']),old=data['old'],new=data['new'],status='LOCAL_FUNCTIONAL_LAB_VALIDATED' if name.startswith('100') and local_ok else 'PROVED_MEASURED_NOT_DEPLOYED'))
    for row in read(O/'seven/decisions.json')['rows']:offsets.append(dict(module=row['module'],image_SHA256=row['identity']['image_sha256'],RVA=hex(row['RVA']),file_offset='',old=row['identity']['old'],new=row['identity']['new'],status=row['speed_decision']+';'+row['space_decision']))
    save('permanent-seeds-v66.json',dict(seeds=seeds,previous_seeds_retained=True,profile_costs_independent=True,no_automatic_certificate_transfer=True));output=io.StringIO(newline='');writer=csv.DictWriter(output,fieldnames=['module','image_SHA256','RVA','file_offset','old','new','status']);writer.writeheader();writer.writerows(offsets);(O/'OFFSETS-Y-DECISIONES.csv').write_text(output.getvalue(),encoding='utf-8-sig',newline='')
    save('experimental-NTDLL-window.json',dict(identity=seeds[1]['identity'],old=seeds[1]['old'],new=seeds[1]['new'],functional_component_lab_validated=local_ok,Windows_speed_evidence=case['timing'],applied_in_memory_of_owned_private_alias=True,source_on_disk_restored_or_unchanged=True,OS_Server2003_deployment_admitted=False,ISO_published=False,certified_reusable_bytes=0,blocked_by=['Actual Server2003 boot/application/stability and global code-reader/entry contracts','Independent targetCPU Windows profiles','Whole-system performance and orderly lifecycle certificate']))
    protected()
    decision('boot','partial',['boot/allocation-aware-contract.json','boot/final-vm-manifest.json'],[] if latest['lifecycle']['native_shutdown_evidence_ready'] else ['Cold boot restored; full orderly restart/shutdown not certified'],'Close the native lifecycle transition independently of arithmetic')
    decision('COM','partial',['Windows/native-batch/v66-native-batch-r1/analysis.json'],['Whole-system lifecycle independent of qualified49class/392object workload'],'Preserve qualified lifecycle coverage; future real Setup/Execute and fallback application paths')
    decision('seven-server','complete',['seven/decisions.json'],[], 'Seven decisions closed: reject486speed; specific space blockers retained')
    decision('arithmetic','partial',['arithmetic/100-exact24.json','Windows/native-Time-r4/native-results.json','experimental-NTDLL-window.json'],['Server2003 OS deployment validation remains independent'],'Keep exact-length profitable candidates and scoped native results')
    decision('DXT','partial',['DXT/closure-ledger.json','Windows/native-batch/v66-native-batch-r1/analysis.json'],['Stack observers/lifetime, implicit-memoryXCHG and global applicability'],'Do not allocate9/23potential bytes')
    decision('integration','not-admitted',['experimental-NTDLL-window.json'],['No Server2003 full-system certificate'],'Preserve one-window lab recipe; do not publish ISO')
    decision('report','complete',['INFORME-v66.txt','OFFSETS-Y-DECISIONES.csv','FUENTES-Y-REPRODUCCION.csv'])
    import document_v66 as D
    sys.argv=['document_v66.py'];D.main();storage();print('Session finalized with scoped native evidence and unchanged protected media',flush=True)

if __name__=='__main__':main()
