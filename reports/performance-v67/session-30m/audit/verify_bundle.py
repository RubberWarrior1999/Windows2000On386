"""Check all local records and frozen inputs in the audit subdirectory."""
import sys,json,csv,hashlib,collections
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def data(name):return json.loads((HERE/name).read_bytes())
def main():
    assert __debug__
    r=data('ram.json');c=data('cfg.json');v=data('validation.json');a=data('crosscheck.json');z=data('reconcile.json');w=data('windows.json')
    assert sha(HERE/'kernel-sites.csv')==z['table_SHA256'] and sha(HERE/'ram.json')==w['ram_file_SHA256']
    for corpus in [r,c,v,a,z]:
        for key,d in corpus['inputs'].items():
            source=HERE/key
            if source.is_file():assert sha(source)==d
    files={};hashes={}
    for x in r,c,v,a,z:
        for name,h in x['inputs'].items():
            assert hashes.setdefault(name,h)==h
    assert all(t['fix_SHA256']==v['fix_expected_SHA256'] for t in r['samples'].values())
    rows=[s for mod in c['modules'].values() for s in mod['sites']]
    assert len(rows)==1456 and sum(x['class']=='direct_CFG' for x in rows)==469
    assert sum(x['visited'] for x in c['modules'].values())==614210
    assert sum(x['class'].startswith('operand') for x in rows)==208
    assert sum(x['class'].startswith('directory') for x in rows)==171
    assert sum(len(x['manifest_rvas']) for x in rows)==724
    assert sum(bool(x['manifest_rvas']) for x in rows)==719
    extra=[q for sub in a['secondary_linear_only'].values() for q in sub]
    assert len(extra)==575 and sum(q['class_linear']=='aligned' for q in extra)==280
    assert sum(q['manifest'] and q['class_linear']=='aligned' for q in extra)==271
    assert len(a['ntdll_confirmed_changes'])==13
    assert all(x['mode']==3 and x['status']==0 and x['state']==1 and x['flags']=='01'*12 for x in a['ntdll_states'].values())
    assert sum(x['cfg']+x['profile_only'] for x in z['by_family'].values())==393
    assert sum(x['profile'] for x in z['by_family'].values())==191
    assert sum(x['no_cfg_no_profile'] for x in z['by_family'].values())==149
    assert w['summary']['full_windows']==2363 and w['summary']['residual_sites']==78
    assert sum(t['preserved_suffix'] for t in w['summary']['by_capture'].values())==429
    assert sum(any(s['state']=='branch_prefix' for s in b['states'].values()) for b in r['blocks'])==416
    assert len(a['absent_windows_with_historical_helper'])==13
    assert all(x['ud_count']==sum(t for key,t in x.items() if key!='ud_count') for x in r['deltas'].values())
    for file in sorted(HERE.iterdir()):
        if file.suffix.lower() in ('.json','.csv','.md','.py'):
            files[file.name]=sha(file)
    assert len(files)==15,len(files)
    raw=''.join(h+'  '+f+'\n' for f,h in files.items()).encode()
    target=HERE/'SHA256SUMS.txt'
    if target.exists():assert target.read_bytes()==raw
    else:target.write_bytes(raw)
    assert target.read_bytes()==raw
    print('PASS',len(files),'files',sum(f.stat().st_size for f in HERE.iterdir() if f.is_file()),'bytes','index',sha(target))
if __name__=='__main__':main()
