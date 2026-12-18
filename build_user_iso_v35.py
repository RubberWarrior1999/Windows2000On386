"""Integrate only exact, tested user images into v34's main files and CABs."""
import io,json,shutil
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
from build_user_atomics_iso_v33 import sha,run
R=d.R;O=R/'installer-v35';WORK=O/'media';TARGET=R.parent/'Windows 2000 - 386 installer v35 experimental.iso'
def load(p):return json.loads(Path(p).read_text())

def main():
    manifest=load(O/'user-atomics.json');index=load(O/'media-index.json');tests=load(R/'reports/iteration35-user-tests.json');verify=load(R/'reports/iteration35-image-compatibility-tests.json')
    guards=load(R/'reports/iteration35-startup-guard-tests.json')
    assert tests['status']==verify['status']==guards['status']=='PASS';assert {x['sha256'] for x in tests['modules']}=={x['sha256'] for x in manifest['modules']}
    assert {x['sha256'] for x in verify['images']}=={x['sha256'] for x in manifest['modules']}
    source=Path(index['source']);assert sha(source)==index['source_sha256'] and not TARGET.exists() and not WORK.exists();assert shutil.disk_usage(TARGET.parent).free>3*source.stat().st_size
    targets={x['original_sha256']:Path(x['path']) for x in manifest['modules']}
    for row in manifest['modules']:assert sha(row['path'])==row['sha256']
    replacements={e['source_sha256']:targets[e['canonical_sha256']] for e in index['entries']}
    WORK.mkdir();updates={};changes=[];found=set()
    for n,cab in enumerate(index['cabinets']):
        original=Path(cab['source']);assert sha(original)==cab['sha256'];folder=WORK/f'cab-{n:02}';folder.mkdir();new=folder/'rebuilt';new.mkdir();verified=folder/'verified';verified.mkdir()
        expected={};applied=[];lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{new}"',f'.Set RptFileName="{folder}/cab.rpt"',f'.Set InfFileName="{folder}/cab.inf"']
        for entry in cab['members']:
            old=Path(cab['folder'])/'original'/entry['name'];h=sha(old);assert h==cab['hashes'][entry['name']] and old.stat().st_size==entry['size'];payload=replacements.get(h,old);expected[entry['name']]=sha(payload)
            if payload!=old:applied.append(dict(name=entry['name'],before_sha256=h,after_sha256=expected[entry['name']]));found.add(h)
            lines.append(f'"{payload}" "{entry["name"]}"')
        if not applied:continue
        ddf=folder/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
        out=new/'updated.cab';run(['C:/Windows/System32/expand.exe','-F:*',str(out),str(verified)])
        assert {p.name:sha(p) for p in verified.iterdir() if p.is_file()}==expected
        assert {x['name'] for x in media.table(out.read_bytes())}==set(expected)
        updates[cab['path']]=out;changes.append(dict(path=cab['path'],members=applied,verified_members=len(expected),sha256=sha(out)));print(cab['path'],len(applied),'CAB replacements / every member verified',flush=True)
    for n,entry in enumerate(index['entries']):
        if entry['cabinet']:continue
        path=entry['iso_path'];original=Path(entry['path']);h=sha(original);assert h==entry['source_sha256'];payload=replacements[h]
        if entry['compressed']:
            folder=WORK/f'file-{n:03}';folder.mkdir();stage=folder/'payload';stage.mkdir();named=stage/entry['name'];shutil.copyfile(payload,named)
            output=folder/('new-'+Path(path).name);run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(named),str(output)])
            table=media.table(output.read_bytes());assert len(table)==1 and table[0]['name'].lower()==entry['name'].lower()
            check=folder/('verify-'+entry['name']);run(['C:/Windows/System32/expand.exe',str(output),str(check)]);assert sha(check)==sha(payload)
        else:output=payload
        updates[path]=output;found.add(h);changes.append(dict(path=path,before_sha256=h,after_sha256=sha(payload),payload_sha256=sha(output)))
        if n%40==0:print('Main media entries verified',n,flush=True)
    assert found==set(replacements)
    cd=media.pycdlib.PyCdlib();cd.open(str(source));before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
    boot=cd.eltorito_boot_catalog.initial_entry;meta=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with source.open('rb') as f:f.seek(boot.load_rba*2048);boot_bytes=f.read(boot.sector_count*512)
    def present():return {directory.rstrip('/')+'/'+name for directory,dirs,files in cd.walk(iso_path='/') for name in files}
    current=present()
    for path in updates:
        assert path in before['joliet_path']
        if path in current:cd.rm_file(iso_path=path);current=present()
    assert set(before['iso_path'])-current==set(updates)
    for path,file in updates.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    cd.write(str(TARGET));cd.close();check=media.pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(updates[path]) if path in updates else h),(kind,path)
    boot=check.eltorito_boot_catalog.initial_entry;assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==meta
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_bytes
    check.close();assert sha(source)==index['source_sha256']
    parent=load(R/'reports/iteration34-iso.json')
    value=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,source=str(source),source_sha256=index['source_sha256'],changes=changes,
        user_images=len(manifest['modules']),new_native_sites=manifest['new_sites'],all_other_iso_and_joliet_files_unchanged=True,all_cabinet_members_roundtrip_verified=True,
        compressed_main_member_names_verified=True,kernels_ntdll_and_previous_nonreplaced_payloads_unchanged=True,boot_image_unchanged=True,
        unpatched_variants=index['unmatched_variants'],retained_archives=index['retained_archives'],signature_policy=parent['signature_policy'],source_preserved=True,vm_modified=False,live_boot_tested=False)
    (R/'reports/iteration35-iso.json').write_text(json.dumps(value,indent=2)+'\n');print(str(TARGET),value['sha256'],flush=True)
if __name__=='__main__':main()
