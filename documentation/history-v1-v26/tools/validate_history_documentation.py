from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,csv,gzip,zipfile,re,io,shutil
R=Path(__file__).resolve().parent;O=R/'documentation/history-v1-v26'
load=lambda name:json.loads((O/name).read_text(encoding='utf-8'))
sha=lambda b:hashlib.sha256(b).hexdigest()
meta=load('collection-metadata.json');idx=load('source-index.json')
with zipfile.ZipFile(O/'source-evidence.zip') as z:
    assert z.testzip() is None and len(z.namelist())==len(idx)==meta['source_files_archived']
    for x in idx:
        b=z.read(x['source']);assert sha(b)==x['archived_utf8_sha256']
        assert not re.search(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b',b.decode('utf-8'))
rows=list(csv.DictReader((O/'sites-unique.csv').open(encoding='utf-8-sig',newline='')))
assert len(rows)==meta['unique_sites_by_module_hash_rva_bytes_domain']==4613
assert all(x['file_offset'] and x['file_offset_verification']=='exact source hash and bytes verified' for x in rows)
with gzip.open(O/'sites-history.csv.gz','rt',encoding='utf-8-sig',newline='') as f:
    history=list(csv.DictReader(f))
assert len(history)==meta['historical_compiled_records']==56736
assert len([r for r in history if r['iteration']=='19'])==8294
assert len(load('kernel-metadata.json'))==30
assert len(load('modules-latest-kernel19.json'))==70
iso=load('iso-manifest.json');assert [x['iteration'] for x in iso]==list(range(1,27))
assert iso[21]['sha256']==iso[20]['sha256']==iso[22]['sha256']
faults=[('shlwapi.dll','0x3b2dd','f00fb111'),('afd.sys','0x125e6','f00fc101'),('afd.sys','0x1166d','f00fb111'),('txfaux.dll','0xcb45','f00fb111'),('txfaux.dll','0xc060','f00fb111'),('tcpip.sys','0x45bad','f00fc101')]
for name,rva,b in faults:assert any(x['module'].lower()==name and x['rva']==rva and x['bytes']==b for x in rows),(name,rva)
links=[]
for lang in ('ES','EN'):
    doc=(O/f'Windows-2000-386-History-{lang}.md').read_text(encoding='utf-8')
    assert len(re.findall(r'^### v\d+ —',doc,re.M))==26 and '{{' not in doc
    assert not re.search(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b',doc)
    for target in re.findall(r'\]\((\.\./[^)]+)\)',doc):
        p=(O/target).resolve();assert p.exists(),str(p);links.append(str(p))
reader=load('reader-validation.json');assert reader['status']=='PASS'
with Path(iso[-1]['iso']).open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==iso[-1]['sha256']
tools=O/'tools';tools.mkdir(exist_ok=True)
for name in ('collect_history_documentation.py','write_history_documentation.py','validate_history_reader.cjs','validate_history_documentation.py'):
    shutil.copy2(R/name,tools/name)
report={'utc':datetime.now(timezone.utc).isoformat(),'status':'PASS','source_archive_entries':len(idx),'source_archive_hashes_verified':True,'unique_sites':len(rows),'historical_records':len(history),'compiled_file_offsets_source_verified':meta['file_offsets_verified_records'],'kernel_manifests':30,'latest_module_identities':70,'iterations':26,'local_report_links_checked':len(links),'key_fault_rvas_checked':len(faults),'current_v26_iso_hash_reverified':True,'reader':reader,'vm_accessed':False,'old_full_test_suites_rerun':False}
(O/'documentation-validation.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
files=[p for p in O.rglob('*') if p.is_file() and p.name!='SHA256SUMS.txt']
sums=''.join(f'{sha(p.read_bytes())}  {p.relative_to(O).as_posix()}\n' for p in sorted(files))
(O/'SHA256SUMS.txt').write_text(sums,encoding='utf-8')
package=R/'documentation/Windows-2000-386-v1-v26-bilingual.zip'
with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in sorted(O.rglob('*')):
        if p.is_file():z.write(p,'Windows-2000-386-v1-v26/'+p.relative_to(O).as_posix())
with zipfile.ZipFile(package) as z:assert z.testzip() is None
print(json.dumps(dict(report,package=str(package),package_bytes=package.stat().st_size,package_sha256=sha(package.read_bytes())),indent=2))
