"""Index the retained evidence and offsets without promoting any candidate."""
import csv,gzip,hashlib,json,re,subprocess,sys,zipfile
from collections import Counter
from pathlib import Path

R=Path(__file__).resolve().parent;O=R/'documentation/maintenance-20261203'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def rel(p):return str(p.relative_to(R)).replace('\\','/')

def main():
    plan=json.loads((O/'cleanup-plan.json').read_text(encoding='utf-8'));deleted={Path(x['path']).resolve() for x in plan['delete']}
    files=[R/p for p in subprocess.check_output(['rg','--files','--hidden','-g','!**/.git/**','-g','!86box-v5.2-uart-src/**'],cwd=R,text=True).splitlines()]
    evidence=[];offset_count=0;per_source=Counter();parse_errors=[]
    repair='--repair-encodings' in sys.argv
    excluded_areas=['reports/cab-chains-v43/','reports/strength-v42/exhaustive/extracted-media/']
    relevant=lambda p:(rel(p).startswith(('reports/','installer-')) and p.suffix.lower() in ['.json','.jsonl','.csv','.smt2','.md'])
    selected=[p for p in files if relevant(p) and p.resolve() not in deleted and not any(rel(p).startswith(a) for a in excluded_areas)]
    if repair:
        previous=json.loads((O/'documentation-check.json').read_text(encoding='utf-8'))
        repair_paths={x['path'] for x in previous['parse_exclusions']}
        with (O/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as f:
            for row in csv.DictReader(f):
                if int(row['offset_records']):per_source[row['path']]=int(row['offset_records'])
                evidence.append(dict(path=row['path'],bytes=int(row['bytes']),sha256=row['sha256']))
        assert all(not per_source[x] for x in repair_paths),'Repair must not duplicate previously indexed coordinates'
        selected=[p for p in selected if rel(p) in repair_paths]
        evidence=[x for x in evidence if x['path'] not in repair_paths]
        offset_count=previous['declared_coordinate_records']
    # All original reports remain in place; the index records their exact
    # identity. The normalized offset index is discovery, not integration.
    with gzip.open(O/'offsets-evidence.jsonl.gz','at' if repair else 'wt',encoding='utf-8',compresslevel=3) as out:
        def walk(obj,pointer,context,source):
            nonlocal offset_count
            if isinstance(obj,list):
                for n,item in enumerate(obj):walk(item,pointer+'/'+str(n),context,source)
            elif isinstance(obj,dict):
                ctx=dict(context)
                for k in ['module','name','source','path','source_sha256','module_source_sha256','original_sha256','sha256','status','accepted','applied','classification','operation','kind']:
                    if k in obj and isinstance(obj[k],(str,int,bool)):ctx[k]=obj[k]
                locations={}
                for k,value in obj.items():
                    if re.search(r'(^|_)(rva|offset|address)(s|_|$)',k,re.I):
                        if isinstance(value,int) and not isinstance(value,bool):locations[k]=hex(value)
                        elif isinstance(value,str) and re.fullmatch(r'0[xX][0-9a-fA-F]+',value):locations[k]=value
                if locations:
                    record=dict(source=source,json_pointer=pointer or '/',context=ctx,locations=locations,
                        local_fields={k:v for k,v in obj.items() if isinstance(v,(str,int,float,bool)) or v is None},
                        interpretation='Declared coordinates only; inherit source status. Not an approval or an automatic RVA-to-file-offset conversion.')
                    out.write(json.dumps(record,ensure_ascii=False)+'\n');offset_count+=1;per_source[source]+=1
                for k,value in obj.items():
                    if isinstance(value,(list,dict)):walk(value,pointer+'/'+k.replace('~','~0').replace('/','~1'),ctx,source)
        for p in sorted(selected):
            source=rel(p);evidence.append(dict(path=source,bytes=p.stat().st_size,sha256=sha(p)))
            if p.suffix=='.json':
                try:
                    data=p.read_bytes()
                    try:text=data.decode('utf-8-sig')
                    except UnicodeDecodeError:text=data.decode('cp1252')
                    walk(json.loads(text),'',{},source)
                except (ValueError,UnicodeError,RecursionError) as exc:parse_errors.append(dict(path=source,error=str(exc)))
    with (O/'evidence-index.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['path','bytes','sha256','offset_records']);w.writeheader()
        for row in evidence:w.writerow(dict(row,offset_records=per_source[row['path']]))
    with (O/'offset-sources.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['source','declared_coordinate_records'])
        w.writerows(per_source.most_common())
    sources=[]
    for p in files:
        name=rel(p)
        if p.suffix.lower() not in ['.py','.ps1','.c','.asm','.inf']:continue
        if p.resolve() in deleted or name.startswith(('documentation/','__pycache__/')):continue
        if len(p.relative_to(R).parts)==1 or '/sources/' in name or '/build-source-snapshot/' in name:sources.append(p)
    # Capture local non-package dependencies actually imported by the verifier.
    import superopt_ssa_v55 as s
    external=[]
    for module in list(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if not name:continue
        p=Path(name)
        if p.is_file() and p.suffix=='.py' and p.is_relative_to(R.parent) and not p.is_relative_to(R) and '/tools/python/' not in str(p).replace('\\','/'):
            external.append(p)
    source_rows=[]
    with zipfile.ZipFile(O/'source-snapshot.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(set(sources+external)):
            name=rel(p) if p.is_relative_to(R) else 'external/'+str(p.relative_to(R.parent)).replace('\\','/')
            z.write(p,name);source_rows.append(dict(path=str(p),archive_path=name,sha256=sha(p),bytes=p.stat().st_size))
    dump(O/'source-index.json',dict(archive='source-snapshot.zip',sha256=sha(O/'source-snapshot.zip'),files=source_rows,
        scope='Project sources and imported local support modules; excludes retired QEMU runners, commercial binaries and third-party Python packages.'))
    versions={}
    for name in ['pefile','capstone','keystone','z3','pycdlib','unicorn']:
        try:
            mod=__import__(name);versions[name]=dict(path=getattr(mod,'__file__',None),version=str(getattr(mod,'__version__',mod.get_version_string() if hasattr(mod,'get_version_string') else 'not exposed')))
        except Exception as exc:versions[name]=dict(unavailable=str(exc))
    dump(O/'environment.json',dict(python=sys.version,executable=sys.executable,packages=versions,
        important_local_dependencies=['nt4-386-audit/emulator52/86Box.exe and its ROMs','xp486-cpuid/tools/python','nt4-386-audit/tools/python',
        '386-cpu-identification-audit/iso-update/microsoft_fdi.py','Windows expand.exe/makecab.exe','w64devkit i686 compiler for guest probes'],
        recovery_requires_only='Python standard library',installation_or_software_download_performed=False))
    historical=json.loads((R/'documentation/history-v1-v26/iso-manifest.json').read_text(encoding='utf-8'))
    manifests=[]
    for p in sorted((R/'reports').glob('iteration*-iso.json')):
        try:
            data=json.loads(p.read_text(encoding='utf-8'));manifests.append(dict(report=rel(p),sha256=sha(p),data=data))
        except ValueError:pass
    dump(O/'iso-build-lineage.json',dict(historical_v1_v26=historical,build_manifests=manifests,
        exact_recovery='recovery/manifest.json',promotion_state='v43 latest ISO, v47 not assembled, v54/v55 laboratory only'))
    summary=dict(status='PASS' if not parse_errors else 'COMPLETE_WITH_RECORDED_PARSE_EXCLUSIONS',evidence_files=len(evidence),
        declared_coordinate_records=offset_count,offset_source_files=sum(n>0 for n in per_source.values()),source_files_snapshotted=len(source_rows),
        parse_exclusions=parse_errors,offsets_are_not_all_applied_patches=True,
        older_verified_offsets='documentation/history-v1-v26/sites-unique.csv',QEMU_runners_excluded=True)
    dump(O/'documentation-check.json',summary);print(json.dumps(summary),flush=True)

if __name__=='__main__':main()
