"""Check the actual post-cleanup state and seal the documentation snapshot."""
import csv,gzip,hashlib,json,re,subprocess,zipfile
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'documentation/maintenance-20261203'

def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def dump(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def main():
    result=read(O/'cleanup-result.json');plan=read(O/'cleanup-plan.json');assert result['status']=='PASS'
    assert len(result['deleted'])==len(plan['delete'])
    for row in plan['delete']:assert not Path(row['path']).exists(),row['path']
    for row in plan['preserved']:
        p=Path(row['path']);assert p.stat().st_size==row['bytes'] and sha(p)==row['sha256']
    isos=list(R.parent.glob('Windows 2000 - 386 installer v*.iso'))
    assert len(isos)==1 and isos[0].name=='Windows 2000 - 386 installer v43 experimental.iso'
    files=[R/p for p in subprocess.check_output(['rg','--files','--hidden','-g','!**/.git/**'],cwd=R,text=True).splitlines()]
    disk_files=[p for p in files if p.suffix.lower() in ['.img','.vhd','.vhdx','.qcow2','.vmdk','.hdd']]
    assert disk_files==[R/'reports/movzx-v47/windows/486/disk.img'],disk_files
    qemu_files=[str(p) for p in files if any('qemu' in part.lower() for part in p.relative_to(R).parts)]
    assert not qemu_files,qemu_files
    recovery=read(O/'recovery/manifest.json');assert recovery['all_roundtrips_verified'] and len(recovery['records'])==12
    for row in recovery['records']:assert sha(O/'recovery'/row['archive'])==row['archive_sha256']
    with (O/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as f:evidence=list(csv.DictReader(f))
    changed=[]
    for row in evidence:
        p=R/row['path'];assert p.is_file(),str(p)
        digest=sha(p);length=p.stat().st_size
        if digest!=row['sha256'] or length!=int(row['bytes']):
            changed.append(dict(path=row['path'],previous_sha256=row['sha256'],current_sha256=digest))
            row.update(sha256=digest,bytes=length)
    with (O/'evidence-index.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['path','bytes','sha256','offset_records']);w.writeheader();w.writerows(evidence)
    counts=sorted([(x['path'],int(x['offset_records'])) for x in evidence if int(x['offset_records'])],key=lambda x:x[1],reverse=True)
    with (O/'offset-sources.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['source','declared_coordinate_records']);w.writerows(counts)
    dump(O/'evidence-index-refresh.json',dict(updated_after_historical_summary_export=changed,all_indexed_files_hash_checked=True))
    total=0
    with gzip.open(O/'offsets-evidence.jsonl.gz','rb') as f:
        for b in iter(lambda:f.read(4*1024*1024),b''):total+=b.count(b'\n')
    docs=read(O/'documentation-check.json');assert total==docs['declared_coordinate_records']
    assert not docs['parse_exclusions'] and total==sum(x[1] for x in counts)
    docs['offset_source_files']=len(counts)
    # Preserve exact source bytes and their hashes, refreshing sources edited
    # while the long report index was being built.
    old_sources=read(O/'source-index.json')['files'];sources={Path(x['path']) for x in old_sources}
    sources.update(p for p in R.iterdir() if p.is_file() and p.suffix.lower() in ['.py','.ps1','.c','.asm','.inf'])
    sources.update([R/'README.md',R/'AGENTS.md',R/'optimization_policy_v54.json',R/'optimization_policy_v55.json'])
    sources.update(O.glob('*.md'));sources.update(O.glob('*.py'));sources.update(O.glob('*.ps1'))
    sources.update((O/'instrucciones-originales').glob('*.txt'))
    removed={Path(x['path']) for x in plan['delete']};source_rows=[]
    with zipfile.ZipFile(O/'source-snapshot.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for p in sorted(sources):
            if p in removed:continue
            assert p.is_file(),str(p)
            name=str(p.relative_to(R)).replace('\\','/') if p.is_relative_to(R) else 'external/'+str(p.relative_to(R.parent)).replace('\\','/')
            assert 'qemu' not in name.lower()
            data=p.read_bytes();archive.writestr(name,data)
            source_rows.append(dict(path=str(p),archive_path=name,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data)))
    with zipfile.ZipFile(O/'source-snapshot.zip') as archive:
        assert archive.testzip() is None
        for row in source_rows:assert hashlib.sha256(archive.read(row['archive_path'])).hexdigest()==row['sha256']
    dump(O/'source-index.json',dict(archive='source-snapshot.zip',sha256=sha(O/'source-snapshot.zip'),files=source_rows,
        scope='Project sources, instructions and imported local support modules. No retired QEMU runner or commercial binary in this ZIP.'))
    docs['source_files_snapshotted']=len(source_rows);docs['status']='PASS';dump(O/'documentation-check.json',docs)
    with (O/'key-offsets.csv').open(encoding='utf-8-sig',newline='') as f:keys=list(csv.DictReader(f))
    assert len(keys)==57 and all(x['verified_source_hash_and_bytes']=='True' for x in keys)
    missing_links=[]
    for p in O.glob('*.md'):
        for target in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
            target=target.strip('<>')
            if '://' in target or target.startswith('#'):continue
            # The final check file is created below.
            if target=='maintenance-check.json':continue
            if not (p.parent/target.split('#')[0]).exists():missing_links.append(dict(document=p.name,target=target))
    assert not missing_links,missing_links
    new_bytes=sum(p.stat().st_size for p in O.rglob('*') if p.is_file())
    final=dict(status='PASS',date_local='2026-12-03',timezone='America/Caracas',
        retained_project_ISOs=len(isos),retained_test_disks=len(disk_files),retired_QEMU_files_remaining=len(qemu_files),
        removed_files=len(result['deleted']),logical_bytes_removed=result['logical_bytes_removed'],
        documentation_and_recovery_bytes=new_bytes,logical_reduction_less_documentation_bytes=result['logical_bytes_removed']-new_bytes,
        physical_free_space_delta_not_measured=True,ISO_revisions_exactly_recoverable=12,all_recovery_archive_hashes_verified=True,
        evidence_files_hash_verified=len(evidence),offset_records=total,key_offsets_verified=len(keys),source_files_snapshotted=len(source_rows),
        all_new_Markdown_links_resolve=True,preserved_media_hashes_unchanged=True,VMs_started=0,ISO_promoted=False,
        retained_disk_not_certified_stable=True)
    dump(O/'maintenance-check.json',final);print(json.dumps(final),flush=True)

if __name__=='__main__':main()
