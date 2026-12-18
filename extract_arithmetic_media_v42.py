"""Read-only current-I386 arithmetic source inventory, with hidden expansion.

The original ISO and all earlier revisions remain untouched. CAB names are
validated before native expand is invoked. Distinct PE variants stay distinct.
"""
import json,io,subprocess,shutil,collections,concurrent.futures
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
R=d.R;O=R/'reports/strength-v42/exhaustive';TEMP=O/'extracted-media';BIN=O/'binaries'
EXT={'.exe','.dll','.sys','.ocx','.cpl','.scr','.drv','.tsp','.acm'}

def main():
    O.mkdir(exist_ok=True);assert not (O/'current-media.json').exists();TEMP.mkdir(exist_ok=True);BIN.mkdir(exist_ok=True)
    source=json.loads((R/'reports/iteration41-iso.json').read_text());assert media.sha(source['iso'])==source['sha256'];assert shutil.disk_usage(O).free>2*1024**3
    cd=media.pycdlib.PyCdlib();cd.open(source['iso']);jobs=[];retained=[];containers={}
    for parent,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=parent.rstrip('/')+'/'+name;ext=Path(name).suffix.lower();logical=ext[:-1] if ext.endswith('_') else ext
            if ext!='.cab' and ext not in EXT and not any(ext==x[:-1]+'_' for x in EXT):continue
            buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);raw=buf.getvalue();h=d.sha(raw)
            if h in containers:containers[h]['iso_paths'].append(path);continue
            folder=TEMP/f'{len(jobs):04}';folder.mkdir(exist_ok=True);inp=folder/name;inp.write_bytes(raw)
            record=dict(iso_paths=[path],container_sha256=h,folder=str(folder),input=str(inp),cabinet=ext=='.cab',compressed=ext.endswith('_'))
            if ext=='.cab':
                try:record['members']=media.table(raw)
                except (AssertionError,ValueError) as e:retained.append(dict(iso_path=path,reason=str(e),sha256=h));continue
                if not any(Path(x['name']).suffix.lower() in EXT for x in record['members']):continue
            containers[h]=record;jobs.append(record)
    cd.close();print('Current ISO: unique containers',len(jobs),'unsupported archives',len(retained),flush=True)
    def expand(row):
        folder=Path(row['folder']);dest=folder/'expanded';dest.mkdir(exist_ok=True);inp=Path(row['input'])
        if row['cabinet']:args=['C:/Windows/System32/expand.exe','-F:*',str(inp),str(dest)]
        elif row['compressed']:args=['C:/Windows/System32/expand.exe',str(inp),str(dest/'payload.bin')]
        else:return row,[inp]
        q=subprocess.run(args,capture_output=True,timeout=300,creationflags=0x08000000)
        if q.returncode:raise RuntimeError((row['iso_paths'],q.returncode,(q.stdout+q.stderr).decode('cp1252',errors='replace')[:400]))
        return row,[p for p in dest.iterdir() if p.is_file()]
    images={};nonpe=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for ix,(row,files) in enumerate(pool.map(expand,jobs)):
            for path in files:
                data=path.read_bytes()
                if data[:2]!=b'MZ':continue
                try:p=d.pefile.PE(data=data,fast_load=True)
                except d.pefile.PEFormatError:nonpe.append(dict(container=row['iso_paths'],member=path.name,reason='MZ but not a PE image'));continue
                if p.FILE_HEADER.Machine!=0x14c or p.OPTIONAL_HEADER.Magic!=0x10b:nonpe.append(dict(container=row['iso_paths'],member=path.name,reason='Non-x86 PE32'));continue
                h=d.sha(data);target=BIN/(h+'.bin')
                if not target.exists():target.write_bytes(data)
                assert d.sha(target.read_bytes())==h
                logical=path.name.lower() if row['cabinet'] else Path(row['iso_paths'][0]).name.lower()
                if logical.endswith('_'):
                    canonical=next((x for x in EXT if Path(logical).suffix==x[:-1]+'_'),None)
                    if canonical:logical=Path(logical).stem+canonical
                z=images.setdefault(h,dict(module=logical,path=str(target),sha256=h,current_media=True,locations=[],base=p.OPTIONAL_HEADER.ImageBase,image_size=p.OPTIONAL_HEADER.SizeOfImage))
                z['locations'].append(dict(container=row['iso_paths'],member=path.name if row['cabinet'] else None))
            if (ix+1)%100==0:print('Expanded',ix+1,'/',len(jobs),'unique x86 images',len(images),flush=True)
    report=dict(status='PASS',iso=source['iso'],iso_sha256=source['sha256'],scope='All main executable names and flat cabinets with executable members under I386 in the exact current v41 ISO',
        modules=list(images.values()),containers=jobs,unsupported_archives=retained,excluded_non_PE32=nonpe,original_media_preserved=True,VM_modified=False)
    (O/'current-media.json').write_text(json.dumps(report,indent=2)+'\n');print('Verified current x86 images',len(images),flush=True)

if __name__=='__main__':main()
