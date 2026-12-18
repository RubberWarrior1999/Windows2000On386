"""Match proved source variants against the actual v34 installation media."""
import json,io,shutil
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_user_atomics_iso_v33 import sha,run,nonflat_names
R=d.R;O=R/'installer-v35';WORK=O/'media-index';SOURCE=R.parent/'Windows 2000 - 386 installer v34 experimental.iso'

def main():
    audit=json.loads((R/'reports/user-atomics-v35/validated.json').read_text());assert audit['status']=='PASS'
    parent=json.loads((R/'reports/iteration34-iso.json').read_text());assert sha(SOURCE)==parent['sha256']
    assert not WORK.exists();assert shutil.disk_usage(SOURCE.parent).free>4*SOURCE.stat().st_size
    O.mkdir(exist_ok=True);WORK.mkdir();candidate={x['sha256']:x for x in audit['modules']};names={x['module'].lower() for x in candidate.values()}
    old=json.loads((R/'installer-v34/interlocked.json').read_text());aliases={x['sha256']:x['original_sha256'] for x in old['modules']}
    cd=media.pycdlib.PyCdlib();cd.open(str(SOURCE));entries=[];unmatched=[];cabs=[];retained=[]
    for directory,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=directory.rstrip('/')+'/'+name;lower=name.lower()
            if lower.endswith('.cab'):
                buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);payload=buf.getvalue()
                if payload[:4]!=b'MSCF':continue
                try:members=media.table(payload)
                except (ValueError,AssertionError):
                    matched=[n for n in nonflat_names(payload) if PureWindowsPath(n).name.lower() in names]
                    retained.append(dict(path=path,unverified_names=matched));continue
                wanted=[e for e in members if e['name'].lower() in names]
                if not wanted:continue
                folder=WORK/f'cab-{len(cabs):02}';folder.mkdir();oldfolder=folder/'original';oldfolder.mkdir();source=folder/'source.cab';source.write_bytes(payload)
                run(['C:/Windows/System32/expand.exe','-F:*',str(source),str(oldfolder)])
                hashes={e['name']:sha(oldfolder/e['name']) for e in members}
                cabs.append(dict(path=path,source=str(source),sha256=sha(source),folder=str(folder),members=members,hashes=hashes))
                for entry in wanted:
                    h=hashes[entry['name']];canonical=aliases.get(h,h)
                    row=dict(iso_path=path,member=entry['name'],name=entry['name'].lower(),path=str(oldfolder/entry['name']),source_sha256=h,canonical_sha256=canonical,cabinet=True)
                    (entries if canonical in candidate else unmatched).append(row)
                print('Indexed CAB',path,'members',len(members),flush=True);continue
            target=next((n for n in names if lower in (n,n[:-1]+'_')),None)
            if target is None:continue
            folder=WORK/f'file-{len(entries)+len(unmatched):03}';folder.mkdir();source=folder/name
            with source.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
            if lower.endswith('_'):
                expanded=folder/target;run(['C:/Windows/System32/expand.exe',str(source),str(expanded)])
            else:expanded=source
            h=sha(expanded);canonical=aliases.get(h,h);row=dict(iso_path=path,member=None,name=target,path=str(expanded),source_file=str(source),source_sha256=h,canonical_sha256=canonical,cabinet=False,compressed=lower.endswith('_'))
            (entries if canonical in candidate else unmatched).append(row)
            if (len(entries)+len(unmatched))%40==0:print('Indexed main files',len(entries)+len(unmatched),flush=True)
    cd.close();found={x['canonical_sha256'] for x in entries};absent=[dict(module=r['module'],sha256=h) for h,r in candidate.items() if h not in found]
    result=dict(status='PASS',source=str(SOURCE),source_sha256=parent['sha256'],entries=entries,cabinets=cabs,unmatched_variants=unmatched,absent_candidates=absent,retained_archives=retained,
        matched_images=len(found),matched_occurrences=len(entries),matching_sites=sum(len(candidate[h]['plans']) for h in found),vm_modified=False)
    (O/'media-index.json').write_text(json.dumps(result,indent=2)+'\n');print('MATCHED images',len(found),'sites',result['matching_sites'],'absent',len(absent),flush=True)
if __name__=='__main__':main()
