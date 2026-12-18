"""Integrate the exact tested FLTMGR variant into preserved v38 media copies."""
import io,json,shutil
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
from build_user_atomics_iso_v33 import sha,run,nonflat_names

R=d.R;O=R/'installer-v39';WORK=O/'media';NAME='fltmgr.sys'
TARGET=R.parent/'Windows 2000 - 386 installer v39 experimental.iso'


def main():
    m=json.loads((O/'fltmgr-native.json').read_text());parent=json.loads((R/'reports/iteration38-iso.json').read_text())
    tests=[json.loads((R/f'reports/{n}').read_text()) for n in ('iteration39-fltmgr-native-tests.json',)]
    assert m['status']=='OFFLINE_TESTED' and all(t['status']=='PASS' and t['sha256']==m['sha256'] for t in tests)
    source=Path(parent['iso']);payload=Path(m['path'])
    assert sha(source)==parent['sha256'] and sha(payload)==m['sha256']
    assert not WORK.exists() and not TARGET.exists() and shutil.disk_usage(TARGET.parent).free>4*source.stat().st_size
    WORK.mkdir();cd=media.pycdlib.PyCdlib();cd.open(str(source));updates={};changes=[];retained=[];different=[];matches=0
    for directory,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=directory.rstrip('/')+'/'+name;lower=name.lower()
            if lower.endswith('.cab'):
                buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);binary=buf.getvalue()
                if binary[:4]!=b'MSCF':continue
                try:entries=media.table(binary)
                except (ValueError,AssertionError):
                    assert not any(PureWindowsPath(n).name.lower()==NAME for n in nonflat_names(binary)),('Nonflat FLTMGR copy needs independent integration',path)
                    retained.append(path);continue
                if not any(e['name'].lower()==NAME for e in entries):continue
                folder=WORK/f'cab-{len(changes):02}';folder.mkdir();old=folder/'original';old.mkdir();new=folder/'rebuilt';new.mkdir();check=folder/'verified';check.mkdir()
                src=folder/'source.cab';src.write_bytes(binary);run(['C:/Windows/System32/expand.exe','-F:*',str(src),str(old)])
                expected={};applied=[]
                lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{new}"',f'.Set RptFileName="{folder}/cab.rpt"',f'.Set InfFileName="{folder}/cab.inf"']
                for entry in entries:
                    plain=old/entry['name'];assert plain.stat().st_size==entry['size'];h=sha(plain);target=plain
                    if entry['name'].lower()==NAME:
                        if h==m['source_sha256']:
                            target=payload;matches+=1;applied.append(dict(name=entry['name'],source_sha256=h,sha256=m['sha256']))
                        else:different.append(dict(path=path+'/'+entry['name'],sha256=h,reason='Different exact binary retained, not blindly patched'))
                    expected[entry['name']]=sha(target);lines.append(f'"{target}" "{entry["name"]}"')
                if not applied:continue
                ddf=folder/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
                output=new/'updated.cab';run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(check)])
                assert {p.name:sha(p) for p in check.iterdir() if p.is_file()}==expected
                assert {e['name'] for e in media.table(output.read_bytes())}==set(expected)
                updates[path]=output;changes.append(dict(path=path,members=applied,all_members_verified=len(expected),sha256=sha(output)))
                print(path,'all members verified',len(expected),flush=True);continue
            if lower not in (NAME,NAME[:-1]+'_'):continue
            folder=WORK/f'file-{len(changes):02}';folder.mkdir();src=folder/name
            with src.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
            if lower.endswith('_'):
                plain=folder/NAME;run(['C:/Windows/System32/expand.exe',str(src),str(plain)])
            else:plain=src
            h=sha(plain)
            if h!=m['source_sha256']:
                different.append(dict(path=path,sha256=h,reason='Different exact binary retained'));continue
            if lower.endswith('_'):
                stage=folder/'payload';stage.mkdir();named=stage/NAME;shutil.copyfile(payload,named);output=folder/('new-'+name)
                run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(named),str(output)])
                entries=media.table(output.read_bytes());assert len(entries)==1 and entries[0]['name'].lower()==NAME
                verified=folder/('verified-'+NAME);run(['C:/Windows/System32/expand.exe',str(output),str(verified)]);assert sha(verified)==m['sha256']
            else:output=payload
            updates[path]=output;matches+=1;changes.append(dict(path=path,source_sha256=h,sha256=m['sha256'],payload_sha256=sha(output)))
            print(path,'main payload verified',flush=True)
    assert matches>0,'No exact source FLTMGR variant found'
    # A different variant must be reviewed explicitly rather than advertised as
    # part of this exact-variant release. Stop before writing an ISO if encountered.
    assert not different,different
    before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
    boot=cd.eltorito_boot_catalog.initial_entry;meta=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with source.open('rb') as f:f.seek(boot.load_rba*2048);boot_bytes=f.read(boot.sector_count*512)
    def present():return {folder.rstrip('/')+'/'+n for folder,dirs,files in cd.walk(iso_path='/') for n in files}
    current=present()
    for path in updates:
        assert path in before['joliet_path']
        if path in current:cd.rm_file(iso_path=path);current=present()
    assert set(before['iso_path'])-current==set(updates)
    for path,file in updates.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    cd.write(str(TARGET));cd.close();verify=media.pycdlib.PyCdlib();verify.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(verify,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(updates[path]) if path in updates else h),(kind,path)
    boot=verify.eltorito_boot_catalog.initial_entry
    assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==meta
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_bytes
    verify.close();assert sha(source)==parent['sha256']
    report=dict(status='PASS',iteration=39,iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,
        source=str(source),source_sha256=parent['sha256'],driver_sha256=m['sha256'],changes=changes,matching_copies_updated=matches,
        all_other_iso_and_joliet_files_unchanged=True,all_cab_members_roundtrip_verified=True,compressed_main_member_names_verified=True,
        boot_image_unchanged=True,kernels_and_all_prior_user_optimizations_unchanged=True,source_preserved=True,
        retained_nonflat_archives=retained,unpatched_variants=different,signature_policy=parent['signature_policy'],
        source_iteration=38,lab_v36_private_syscall_not_integrated=True,vm_modified=False,live_boot_tested=False)
    (R/'reports/iteration39-iso.json').write_text(json.dumps(report,indent=2)+'\n')
    print(str(TARGET),report['sha256'],flush=True)


if __name__=='__main__':main()
