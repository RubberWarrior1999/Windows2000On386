"""Rebuild R6 affected logical chains into new output, then full FDI extraction.

All baseline, R5/R6 builds and ISOs remain read-only. This verifies cabinet
reconstruction/extraction, not bootability or Setup inside Windows 9x.
"""
import sys,json,hashlib,struct,collections,time,shutil
from pathlib import Path
import direct_386_backend as d
R=d.R;H=R.parent;SOURCE=H/'386-direct-kernel-lab/r6/media';O=R/'reports/cab-chains-v43'
sys.path.insert(0,str(H/'386-cpu-identification-audit/iso-update'))
from microsoft_fdi import extract

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def entries(path):
    b=path.read_bytes()
    if b[:4]!=b'MSCF':return None
    assert struct.unpack_from('<I',b,8)[0]==len(b)
    at=struct.unpack_from('<I',b,16)[0];rows=[]
    for _ in range(struct.unpack_from('<H',b,28)[0]):
        size,off,folder,date,tim,attr=struct.unpack_from('<II4H',b,at);end=b.index(0,at+16)
        rows.append(dict(name=b[at+16:end].decode('cp1252'),size=size,folder=folder));at=end+1
    return rows

def main():
    O.mkdir(exist_ok=True);assert not (O/'result.json').exists();start=time.monotonic()
    # Freeze the exact reconstruction program; redirect all writes and mutable
    # temporary validation paths into this new report directory.
    code=(SOURCE/'build_cabinets.py').read_text();code=code.replace("O=R/'386-direct-kernel-lab/r6/media'",'O=Path('+repr(str(O))+')')
    code=code.replace("root=O/'baseline-main'/system",'root=Path('+repr(str(SOURCE/'baseline-main'))+')/system')
    code=code.replace('else:os.link(p,dest)','else:dest.write_bytes(p.read_bytes())')
    (O/'patches.json').write_bytes((SOURCE/'patches.json').read_bytes());(O/'rebuild-frozen.py').write_text(code)
    ns={'__name__':'__cab_rebuild__'};exec(compile(code,str(O/'rebuild-frozen.py'),'exec'),ns)
    result=[]
    for system in ('98fe','98se','me'):
        baseline=SOURCE/'baseline-main'/system;rebuilt=O/'cabs'/system/'validation';members=0;changed=0;reports=[];before_hashes={p.name:sha(p) for p in baseline.glob('*.CAB')}
        for index,cab in enumerate(sorted(baseline.glob('*.CAB'))):
            oldentries=entries(cab)
            if oldentries is None:
                reports.append(dict(cab=cab.name,status='NON_MSCF_NOT_A_CHAIN_CAB',sha256=sha(cab)));continue
            aftercab=rebuilt/cab.name;newentries=entries(aftercab);assert newentries is not None
            assert [x['name'] for x in oldentries]==[x['name'] for x in newentries]
            # A file continued FROM the previous cabinet is extracted from its
            # originating cabinet, where FDI follows the complete chain.
            names=[e['name'] for e in oldentries if e['folder'] not in (0xfffd,0xffff)]
            before=O/'full-extraction'/system/'before'/cab.stem;after=O/'full-extraction'/system/'after'/cab.stem
            a=extract(cab,before,names);b=extract(aftercab,after,names)
            assert a['Microsoft_FDICopy_success'] and b['Microsoft_FDICopy_success'],(system,cab.name,a['ERF'],b['ERF'])
            assert not a['callback_errors'] and not b['callback_errors'],(a['callback_errors'],b['callback_errors'])
            aa={x['name'].lower():x for x in a['extracted']};bb={x['name'].lower():x for x in b['extracted']}
            assert set(aa)==set(bb)=={n.lower() for n in names},(system,cab.name,set(names)-set(aa),set(names)-set(bb))
            patchset=json.loads((O/'patches.json').read_text())[system];deltas=[]
            for name,old in aa.items():
                new=bb[name];members+=1
                if old['sha256']!=new['sha256']:
                    assert name in patchset and new['sha256']==patchset[name]['sha256'],(system,cab.name,name,'unexpected content change')
                    changed+=1;deltas.append(name)
                else:assert old['bytes']==new['bytes']
            report=dict(cab=cab.name,source_sha256=before_hashes[cab.name],rebuilt_sha256=sha(aftercab),members=len(aa),changed=deltas,
                continuation_files_extracted_from_origin=True,all_requested_complete=True,host_FDI=True)
            reports.append(report)
            if index%10==0:print('FULL',system,index+1,'cabinets,',members,'members',flush=True)
        assert all(sha(baseline/name)==value for name,value in before_hashes.items())
        r=dict(system=system,cabinets=len(reports),full_members_compared=members,changed_instances=changed,all_other_payloads_exact=True,baseline_unchanged=True,details=reports)
        result.append(r);(O/(system+'-full.json')).write_text(json.dumps(r,indent=2)+'\n');print(system,'FULL PASS',members,flush=True)
    (O/'result.json').write_text(json.dumps(dict(status='PASS',systems=result,elapsed_seconds=time.monotonic()-start,previous_revisions_preserved=True,
        source=str(SOURCE),scope='Independent R6 cabinet reconstruction plus complete Microsoft host FDI extraction of all flat MSCF logical chains; no Windows 9x boot or Setup test'),indent=2)+'\n')

if __name__=='__main__':main()
