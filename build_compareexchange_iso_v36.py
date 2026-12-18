"""Integrate tested v36 kernels into exact v35 main/recovery media copies."""
import io, json, shutil
from pathlib import Path, PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
from build_user_atomics_iso_v33 import sha, run, nonflat_names

R=d.R; O=R/'installer-v36'; WORK=O/'media'
SOURCE=R.parent/'Windows 2000 - 386 installer v35 experimental.iso'
TARGET=R.parent/'Windows 2000 - 386 installer v36 experimental.iso'


def main():
    tests=json.loads((R/'reports/iteration36-compareexchange-tests.json').read_text())
    manifest=json.loads((O/'compareexchange.json').read_text())
    parent=json.loads((R/'reports/iteration35-iso.json').read_text())
    assert tests['status']=='PASS' and manifest['status']=='OFFLINE_TESTED'
    assert {x['sha256'] for x in tests['kernels']}=={x['sha256'] for x in manifest['kernels']}
    assert sha(SOURCE)==parent['sha256'] and not TARGET.exists() and not WORK.exists()
    assert shutil.disk_usage(TARGET.parent).free>4*SOURCE.stat().st_size
    bysha={x['parent_sha256']:Path(x['path']) for x in manifest['kernels']}
    names={x['name'] for x in manifest['kernels']}
    for row in manifest['kernels']:assert sha(row['path'])==row['sha256']
    WORK.mkdir();cd=media.pycdlib.PyCdlib();cd.open(str(SOURCE))
    updates={};changes=[];found=set();unknown=[];retained=[]
    for directory,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=directory.rstrip('/')+'/'+name;lower=name.lower()
            if lower.endswith('.cab'):
                buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);payload=buf.getvalue()
                if payload[:4]!=b'MSCF':continue
                try:entries=media.table(payload)
                except (ValueError,AssertionError):
                    assert not [n for n in nonflat_names(payload) if PureWindowsPath(n).name.lower() in names]
                    retained.append(path);continue
                if not any(e['name'].lower() in names for e in entries):continue
                folder=WORK/f'cab-{len(changes):02}';folder.mkdir()
                old=folder/'original';old.mkdir();new=folder/'rebuilt';new.mkdir();check=folder/'verified';check.mkdir()
                src=folder/'source.cab';src.write_bytes(payload)
                run(['C:/Windows/System32/expand.exe','-F:*',str(src),str(old)])
                expected={};applied=[]
                lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{new}"',f'.Set RptFileName="{folder}/cab.rpt"',f'.Set InfFileName="{folder}/cab.inf"']
                for entry in entries:
                    file=old/entry['name'];assert file.stat().st_size==entry['size']
                    h=sha(file);target=bysha.get(h,file);expected[entry['name']]=sha(target)
                    if target!=file:
                        applied.append(dict(name=entry['name'],before_sha256=h,after_sha256=expected[entry['name']]))
                        found.add(h)
                    elif entry['name'].lower() in names:unknown.append(dict(path=path+'/'+entry['name'],sha256=h))
                    lines.append(f'"{target}" "{entry["name"]}"')
                if not applied:continue
                ddf=folder/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252')
                run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
                output=new/'updated.cab';run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(check)])
                assert {p.name:sha(p) for p in check.iterdir() if p.is_file()}==expected
                assert {e['name'] for e in media.table(output.read_bytes())}==set(expected)
                updates[path]=output
                changes.append(dict(path=path,members=applied,verified_members=len(entries),sha256=sha(output)))
                print(path,'all',len(entries),'members verified',flush=True)
                continue
            target_name=next((n for n in names if lower in (n,n[:-1]+'_')),None)
            if target_name is None:continue
            folder=WORK/f'file-{len(changes):02}';folder.mkdir();src=folder/name
            with src.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
            if lower.endswith('_'):
                plain=folder/target_name;run(['C:/Windows/System32/expand.exe',str(src),str(plain)])
            else:plain=src
            h=sha(plain)
            if h not in bysha:unknown.append(dict(path=path,sha256=h));continue
            if lower.endswith('_'):
                stage=folder/'payload';stage.mkdir();named=stage/target_name;shutil.copyfile(bysha[h],named)
                output=folder/('new-'+name)
                run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(named),str(output)])
                table=media.table(output.read_bytes());assert len(table)==1 and table[0]['name'].lower()==target_name
                check=folder/('verify-'+target_name);run(['C:/Windows/System32/expand.exe',str(output),str(check)])
                assert sha(check)==sha(bysha[h])
            else:output=bysha[h]
            updates[path]=output;found.add(h)
            changes.append(dict(path=path,before_sha256=h,after_sha256=sha(bysha[h]),payload_sha256=sha(output)))
    assert not unknown,unknown
    assert found==set(bysha),(found,set(bysha))
    # Do not silently broaden the media delta if the source layout changes.
    assert set(updates)=={'/I386/SP4.CAB','/I386/NTOSKRNL.EX_','/I386/NTKRNLMP.EX_'}
    before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
    boot=cd.eltorito_boot_catalog.initial_entry
    meta=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with SOURCE.open('rb') as f:f.seek(boot.load_rba*2048);boot_data=f.read(boot.sector_count*512)
    def present():return {directory.rstrip('/')+'/'+n for directory,dirs,files in cd.walk(iso_path='/') for n in files}
    existing=present()
    for path in updates:
        assert path in before['joliet_path']
        if path in existing:cd.rm_file(iso_path=path);existing=present()
    assert set(before['iso_path'])-existing==set(updates)
    for path,file in updates.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    cd.write(str(TARGET));cd.close()
    check=media.pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(updates[path]) if path in updates else h),(kind,path)
    boot=check.eltorito_boot_catalog.initial_entry
    assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==meta
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_data
    check.close();assert sha(SOURCE)==parent['sha256']
    report=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,
        source=str(SOURCE),source_sha256=parent['sha256'],changes=changes,
        tests=str(R/'reports/iteration36-compareexchange-tests.json'),
        all_other_iso_and_joliet_files_unchanged=True,all_cab_members_roundtrip_verified=True,
        compressed_main_member_names_verified=True,boot_image_unchanged=True,source_preserved=True,
        signature_policy=parent['signature_policy'],retained_nonflat_archives=retained,
        dlls_drivers_selectors_and_prior_optimizations_unchanged=True,vm_modified=False,live_boot_tested=False)
    (R/'reports/iteration36-iso.json').write_text(json.dumps(report,indent=2)+'\n')
    print(TARGET,report['sha256'],flush=True)


if __name__=='__main__':main()
