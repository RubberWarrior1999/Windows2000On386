"""Read-only reconstruction of v1-v26; writes documentation, never builds/boots a VM."""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,re,csv,io,gzip,zipfile,collections,sys
R=Path(__file__).resolve().parent
O=R/'documentation/history-v1-v26'; O.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
def digest(b):return hashlib.sha256(b).hexdigest()
def text(p):
    b=p.read_bytes()
    try:return b.decode('utf-8-sig')
    except UnicodeDecodeError:return b.decode('cp1252')
def load(p):return json.loads(text(p))
def redact(s):
    s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[PRODUCT-KEY-REDACTED]',s)
    s=re.sub(r'\b\d{5}-OEM-\d{7}-\d{5}\b','[PRODUCT-ID-REDACTED]',s)
    return s
def save(name,value): (O/name).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def csv_bytes(rows):
    s=io.StringIO(newline=''); w=csv.DictWriter(s,fieldnames=list(rows[0]) if rows else [])
    w.writeheader();w.writerows(rows);return s.getvalue().encode('utf-8-sig')
sources=set()
for p in R.iterdir():
    if p.is_file() and p.suffix.lower() in ('.py','.ps1','.txt') and 'documentation' not in p.name and 'inspect_documentation' not in p.name:sources.add(p)
for p in (R/'reports').glob('*'):
    if p.is_file() and p.suffix.lower() in ('.json','.md','.jsonl') and p.stat().st_size<12*1024**2:sources.add(p)
for p in (R/'reports').rglob('*.md'):sources.add(p)
for folder in ('driver-audit-20261010T0940','v24-bus-binding-20261014T0351Z','v24-isa-binding-20261014T0410Z','v24-serial-binding-20261014T0437Z','v25-remaining-mice-20261014','v24-serial-devices-20261014T0445Z','v21-input-storage-20261013T182409Z','v14-security-20261010T0647','v18-bsod-20261013T0520','xp-vs-w2k-sfc-20261013T023640Z','v17-setup-final-error-20261013T0402'):
    for p in (R/'reports'/folder).glob('*'):
        if p.is_file() and p.suffix.lower() in ('.json','.py','.md','.cfg') and p.stat().st_size<12*1024**2:sources.add(p)
for p in (R/'uart-coherence-fix-v1').rglob('*'):
    if p.is_file() and p.suffix.lower() in ('.patch','.json','.py','.c','.h','.md'):sources.add(p)
manifests=[];historical=[];rejected=[];metadata=[]; unique={};module_summary={}
pe_cache={}
def file_offset(item,kernel,rootmeta):
    domain=item.get('domain','kernel');mod=item.get('module',{})
    if domain=='kernel':p=R/'expanded'/kernel;expected=rootmeta['config']['sha']
    else:
        expected=mod.get('sha256');sp=mod.get('source_path',item.get('source_path',item.get('module_name','')))
        p=R/'expanded'/sp
        if not p.exists() and expected:
            candidates=list((R/'reports/driver-audit-20261010T0940/binaries').glob(expected[:16]+'-*'))
            if len(candidates)==1:p=candidates[0]
    key=(str(p),expected)
    if key not in pe_cache:
        if not p.is_file():pe_cache[key]=None
        else:
            raw=p.read_bytes();pe_cache[key]=(pefile.PE(data=raw,fast_load=True),raw) if expected and digest(raw)==expected else None
    cached=pe_cache[key]
    if not cached:return '', 'source unavailable or hash not matched'
    pe,raw=cached
    try:
        offset=pe.get_offset_from_rva(item['rva']); b=bytes.fromhex(item['bytes'])
        if raw[offset:offset+len(b)]!=b:return '', 'source bytes differ; see relocation/manifest'
        return hex(offset),'exact source hash and bytes verified'
    except Exception:return '', 'no file-backed mapping verified'

for n in range(3,20):
    for p in sorted((R/f'installer-v{n}').glob('*.manifest.json')):
        sources.add(p);d=load(p);manifests.append(p)
        meta={k:v for k,v in d.items() if k not in ('items','rejected')};meta['iteration']=n;meta['manifest']=str(p.relative_to(R));meta['compiled_records']=len(d['items']);metadata.append(meta)
        for item in d['items']:
            mod=item.get('module',{});domain=item.get('domain','kernel')
            name=item.get('module_name',d['name']);modulehash=mod.get('sha256',d['config']['sha'] if domain=='kernel' else '')
            off,status=file_offset(item,d['name'],d)
            row={'iteration':n,'handler_kernel':d['name'],'handler_kernel_sha256':d['output_sha256'],
                'domain':domain,'module':name,'module_source_sha256':modulehash,'rva':hex(item['rva']),
                'file_offset':off,'file_offset_verification':status,'bytes':item['bytes'],'instruction':item['asm'],
                'operation':item['op'],'size':item['size'],'preferred_base':hex(item.get('preferred_base',0)) if domain=='user' else '',
                'module_image_size':hex(mod.get('image_size',0)) if mod else '',
                'module_checksum':hex(mod.get('checksum',0)) if mod else '',
                'operand_relocations':json.dumps(item.get('operand_relocations',item.get('relocations',[]))),
                'memory':json.dumps(item.get('memory',{}),sort_keys=True),'manifest':str(p.relative_to(R))}
            historical.append(row)
            key=(name.lower(),modulehash,item['rva'],item['bytes'],domain)
            if key not in unique:unique[key]=dict(row,first_manifest_iteration=n,last_manifest_iteration=n,handler_kernels=set(),iterations=set())
            u=unique[key];u['last_manifest_iteration']=n;u['handler_kernels'].add(d['name']);u['iterations'].add(n)
        for item in d.get('rejected',[]):rejected.append(dict(iteration=n,handler_kernel=d['name'],manifest=str(p.relative_to(R)),**item))
for p in R.glob('installer-v*/**/*.json'):
    if p.stat().st_size<4*1024**2 and not any(x in p.parts for x in ('verified','extracted')):sources.add(p)
for n in range(3,20):
    for p in (R/f'installer-v{n}').glob('*.asm'):sources.add(p)
for p in R.glob('installer-v*/build-source-snapshot/*.py'):sources.add(p)
for p in (R/'reports/v25-media-before-isa').glob('*.json'):sources.add(p)
latest=[r for r in historical if r['iteration']==19]
unique_rows=[]
for u in sorted(unique.values(),key=lambda x:(x['module'].lower(),x['module_source_sha256'],int(x['rva'],16))):
    u=dict(u);u['handler_kernels']=','.join(sorted(u['handler_kernels']));u['iterations']=','.join(map(str,sorted(u['iterations'])))
    u.pop('iteration');u.pop('handler_kernel');u.pop('handler_kernel_sha256');unique_rows.append(u)
(O/'sites-unique.csv').write_bytes(csv_bytes(unique_rows))
with gzip.open(O/'sites-history.csv.gz','wb',compresslevel=9) as f:f.write(csv_bytes(historical))
save('kernel-metadata.json',metadata);save('rejected-manifest-records.json',rejected)
by_module={}
for r in latest:
    key=(r['module'].lower(),r['module_source_sha256'],r['domain'])
    m=by_module.setdefault(key,{'module':r['module'],'source_sha256':r['module_source_sha256'],'domain':r['domain'],'sites':set(),'operations':collections.Counter(),'handler_kernels':set()})
    site=(r['rva'],r['bytes'])
    if site not in m['sites']:m['sites'].add(site);m['operations'][r['operation']]+=1
    m['handler_kernels'].add(r['handler_kernel'])
modules=[]
for m in by_module.values():
    m=dict(m);m['sites']=len(m['sites']);m['operations']=dict(m['operations']);m['handler_kernels']=sorted(m['handler_kernels']);modules.append(m)
modules.sort(key=lambda x:(x['domain'],x['module'].lower(),x['source_sha256']))
save('modules-latest-kernel19.json',modules)
iso=[]
for n in range(1,27):
    choices=[R/'reports'/f'iteration{n}-iso.json',R/'reports'/f'iteration{n}-summary.json',R/'reports'/f'iteration{n}-lfh-off.json',R/'reports'/f'iteration{n}-portable-boot.json',R/'reports'/f'iteration{n}-self-boot.json',R/'reports'/f'iteration{n}-pci-iso.json',R/'reports'/f'iteration{n}-bus-iso.json']
    for p in choices:
        if not p.exists():continue
        d=load(p);h=d.get('output_iso_sha256',d.get('iso_sha256',d.get('sha256')))
        name=d.get('output_iso',d.get('iso',d.get('output','')))
        if h and name:
            if n==1:h=d['output_sha256']
            iso.append({'iteration':n,'artifact_type':'disk/VM variant, ISO21 reused' if n in (22,23) else 'ISO',
                'iso':name,'sha256':h,'bytes':d.get('bytes',d.get('iso_bytes','')),'source_report':str(p.relative_to(R)),
                'hash_origin':'recorded build manifest; not a new historical ISO hash measurement'});break
    else:
        # v1 uses an older schema.
        if n==1:
            p=choices[0];d=load(p);iso.append({'iteration':1,'artifact_type':'ISO','iso':d['output'],'sha256':d['output_sha256'],'bytes':d['bytes'],'source_report':str(p.relative_to(R)),'hash_origin':'recorded build manifest'})
        else:raise AssertionError(f'No ISO provenance for iteration {n}')
save('iso-manifest.json',iso);(O/'iso-manifest.csv').write_bytes(csv_bytes(iso))
# Direct changes are deliberately separate from untouched driver sites covered
# through the shim. Exact file offsets are derived from the corresponding PE.
direct=[]
for n in range(3,20):
    for p in sorted((R/f'installer-v{n}').glob('*.manifest.json')):
        d=load(p);original=(R/'expanded'/d['name']).read_bytes();patched=(p.parent/d['name']).read_bytes()
        assert digest(original)==d['config']['sha'] and digest(patched)==d['output_sha256']
        oldpe=pefile.PE(data=original,fast_load=True);newpe=pefile.PE(data=patched,fast_load=True)
        changes=[('cpu_gate',d['config']['gate'],2),('ud_hook',d['config']['hook'],6)]
        changes += [('diagnostic_cr4',x['site_rva'],len(bytes.fromhex(x['original_bytes']))) for x in d.get('diagnostic_cr4_patches',[])]
        if 'cow_pf_call_rva' in d:changes.append(('native_cow_call',d['cow_pf_call_rva'],5))
        if 'boot_animation_patch' in d:changes.append(('animation_call',d['boot_animation_patch']['call_rva'],5))
        for role,rva,size in changes:
            a=oldpe.get_offset_from_rva(rva);b=newpe.get_offset_from_rva(rva)
            direct.append({'iteration':n,'module':d['name'],'role':role,'rva':hex(rva),'source_file_offset':hex(a),'output_file_offset':hex(b),'before':original[a:a+size].hex(),'after':patched[b:b+size].hex(),'output_sha256':d['output_sha256'],'source_manifest':p.relative_to(R).as_posix()})
direct.insert(0,{'iteration':1,'module':'SETUPLDR.BIN','role':'cpu_gate','rva':'','source_file_offset':'0x1f2c6','output_file_offset':'0x1f2c6','before':'740b','after':'eb0b','output_sha256':load(R/'reports/iteration1-iso.json')['loader_patched_sha256'],'source_manifest':'reports/iteration1-iso.json'})
for n,name,source,roles,report in [
    (2,'ntkrnlmp.exe',R/'expanded/ntkrnlmp.exe',[('cpu_gate',0x15742e,2)],'installer-v2/kernel-patch.json'),
    (13,'lsasrv.dll',R/'reports/lsass-lfh-selection/lsasrv.dll',[('cx8_lfh_hook',0x359c3,7),('cx8_lfh_thunk',0x6e560,len(bytes.fromhex(load(R/'installer-v13/lfh-policy.json')['thunk_bytes'])))],'installer-v13/lfh-policy.json'),
    (18,'sfc.dll',R/'reports/xp-vs-w2k-sfc-20261013T023640Z/w2k-WINNT.1_SYSTEM32_SFC.DLL',[('withdrawn_private_trust_call',0x9713,6),('withdrawn_private_trust_call',0x9783,6)],'installer-v18/sfc-policy.json'),
    (19,'sfc.dll',R/'reports/xp-vs-w2k-sfc-20261013T023640Z/w2k-WINNT.1_SYSTEM32_SFC.DLL',[('withdrawn_private_trust_call',0x9713,6),('withdrawn_private_trust_call',0x9783,6)],'installer-v19/sfc-policy.json')]:
    original=source.read_bytes();patched=(R/f'installer-v{n}'/name).read_bytes()
    oldpe=pefile.PE(data=original,fast_load=True);newpe=pefile.PE(data=patched,fast_load=True)
    for role,rva,size in roles:
        a=oldpe.get_offset_from_rva(rva);b=newpe.get_offset_from_rva(rva)
        direct.append({'iteration':n,'module':name,'role':role,'rva':hex(rva),'source_file_offset':hex(a),'output_file_offset':hex(b),'before':original[a:a+size].hex(),'after':patched[b:b+size].hex(),'output_sha256':digest(patched),'source_manifest':report})
direct.sort(key=lambda x:(x['iteration'],x['module'],x['role'],x['rva']))
(O/'direct-patches.csv').write_bytes(csv_bytes(direct))
save('direct-patches.json',direct)
archive_index=[]
with zipfile.ZipFile(O/'source-evidence.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in sorted(sources):
        raw=p.read_bytes()
        try:s=redact(text(p));payload=s.encode('utf-8')
        except (UnicodeError,ValueError):continue
        relative=p.relative_to(R).as_posix();z.writestr(relative,payload)
        archive_index.append({'source':relative,'original_sha256':digest(raw),'archived_utf8_sha256':digest(payload),'source_bytes':len(raw),'archived_bytes':len(payload),'redaction_applied':s!=text(p)})
save('source-index.json',archive_index)
counts={'generated_utc':datetime.now(timezone.utc).isoformat(),'manifest_files':len(manifests),
    'historical_compiled_records':len(historical),'unique_sites_by_module_hash_rva_bytes_domain':len(unique_rows),
    'latest_compiled_records_both_kernels':len(latest),'latest_module_identities':len(modules),
    'file_offsets_verified_records':sum(bool(r['file_offset']) for r in historical),'source_files_archived':len(archive_index),
    'archive_bytes':(O/'source-evidence.zip').stat().st_size,'vm_read_or_changed':False,
    'notes':['Historical records repeat sites across iterations/kernels; they are not distinct failures.',
             'v12/v13 reuse v11 kernel; v20-v26 reuse v19 kernel. v22/v23 reuse ISO v21.',
             'Module offsets are computed only after exact source SHA256 and instruction bytes match.',
             'ZIP contains text/code/manifests, not proprietary binaries, RAM, ISOs or disk images.',
             'Archived text is UTF8 normalized and product-key/product-ID redacted; original hashes are separate.',
             'The project is a locally rooted build, not a standalone source/dependency distribution.']}
save('collection-metadata.json',counts)
print(json.dumps(counts,indent=2))
