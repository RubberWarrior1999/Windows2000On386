"""Exact-hash v34 media integration with complete CAB/ISO roundtrip checks."""
import io,json,shutil
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
from build_user_atomics_iso_v33 import sha,run,nonflat_names
R=d.R;O=R/'installer-v34';WORK=O/'media';SOURCE=R.parent/'Windows 2000 - 386 installer v33 experimental.iso';TARGET=R.parent/'Windows 2000 - 386 installer v34 experimental.iso'
def load(p):return json.loads(Path(p).read_text())

def main():
    tests=[load(R/f'reports/{name}') for name in ('iteration34-tests.json','iteration34-kernel-exchange-tests.json','iteration34-compatibility-tests.json')]
    assert all(x['status']=='PASS' for x in tests);m=load(O/'interlocked.json');parent=load(R/'reports/iteration33-iso.json')
    assert sha(SOURCE)==parent['sha256'] and not TARGET.exists() and not WORK.exists();assert shutil.disk_usage(TARGET.parent).free>4*SOURCE.stat().st_size
    prior={x['module']:x for x in load(R/'installer-v33/user-native-atomics.json')['modules']};bysha={};names=set();manifest=[]
    nt_old=load(R/'installer-v32/user-bswap.json')['sha256']
    for row in m['modules']:
        source=nt_old if row['module']=='ntdll.dll' else prior[row['module']]['sha256'] if row['module'] in prior else row['original_sha256']
        assert sha(row['path'])==row['sha256'];bysha[source]=Path(row['path']);names.add(row['module']);manifest.append(dict(module=row['module'],source_sha256=source,sha256=row['sha256'],path=row['path']))
    for row in load(O/'direct-drivers.json')['modules']:
        if 'v34_native_exchange' in row:
            assert sha(row['path'])==row['sha256'];bysha[row['v34_native_exchange']['parent_sha256']]=Path(row['path']);names.add(row['module'])
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        new=load(O/(name+'.manifest.json'));old=load(R/'installer-v32'/(name+'.manifest.json'));assert sha(O/name)==new['output_sha256']
        assert tests[1]['kernel_sha256']==m['kernel_sha256'] if name=='ntoskrnl.exe' else True
        bysha[old['output_sha256']]=O/name;names.add(name)
    WORK.mkdir();cd=media.pycdlib.PyCdlib();cd.open(str(SOURCE));updates={};changes=[];found=set();unknown=[];retained=[]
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
                folder=WORK/f'cab-{len(changes):02}';folder.mkdir();old=folder/'original';old.mkdir();new=folder/'rebuilt';new.mkdir();check=folder/'verified';check.mkdir()
                src=folder/'source.cab';src.write_bytes(payload);run(['C:/Windows/System32/expand.exe','-F:*',str(src),str(old)])
                expected={};applied=[];lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{new}"',f'.Set RptFileName="{folder}/cab.rpt"',f'.Set InfFileName="{folder}/cab.inf"']
                for e in entries:
                    file=old/e['name'];assert file.stat().st_size==e['size'];h=sha(file);target=bysha.get(h,file);expected[e['name']]=sha(target)
                    if target!=file:applied.append(dict(name=e['name'],before_sha256=h,after_sha256=expected[e['name']]));found.add(h)
                    elif e['name'].lower() in names:unknown.append(dict(path=path+'/'+e['name'],sha256=h,reason='Different exact binary: retained, not patched without proof'))
                    lines.append(f'"{target}" "{e["name"]}"')
                if not applied:continue
                ddf=folder/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
                output=new/'updated.cab';run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(check)])
                assert {p.name:sha(p) for p in check.iterdir() if p.is_file()}==expected
                assert {e['name'] for e in media.table(output.read_bytes())}==set(expected)
                updates[path]=output;changes.append(dict(path=path,members=applied,verified_members=len(entries),sha256=sha(output)));print(path,len(applied),'CAB replacements verified',flush=True);continue
            target_name=next((n for n in names if lower in (n,n[:-1]+'_')),None)
            if target_name is None:continue
            folder=WORK/f'file-{len(changes):02}';folder.mkdir();src=folder/name
            with src.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
            if lower.endswith('_'):
                plain=folder/target_name;run(['C:/Windows/System32/expand.exe',str(src),str(plain)])
            else:plain=src
            h=sha(plain)
            if h not in bysha:unknown.append(dict(path=path,sha256=h,reason='Different exact binary retained'));continue
            if lower.endswith('_'):
                output=folder/('new-'+name);run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(bysha[h]),str(output)])
                check=folder/('verify-'+target_name);run(['C:/Windows/System32/expand.exe',str(output),str(check)]);assert sha(check)==sha(bysha[h])
            else:output=bysha[h]
            updates[path]=output;found.add(h);changes.append(dict(path=path,before_sha256=h,after_sha256=sha(bysha[h]),payload_sha256=sha(output)));print(path,'main replacement verified',flush=True)
    assert found==set(bysha),(set(bysha)-found,unknown)
    assert not any(any(n in x['path'].lower() for n in ('ntdll','ntoskrnl','ntkrnlmp','kernel32')) for x in unknown),'Unmapped core/recovery copy'
    before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')};boot=cd.eltorito_boot_catalog.initial_entry;meta=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with SOURCE.open('rb') as f:f.seek(boot.load_rba*2048);boot_data=f.read(boot.sector_count*512)
    def present():return {directory.rstrip('/')+'/'+n for directory,dirs,files in cd.walk(iso_path='/') for n in files}
    existing=present()
    for path in updates:
        assert path in before['joliet_path']
        if path in existing:cd.rm_file(iso_path=path);existing=present()
    assert set(before['iso_path'])-existing==set(updates)
    for path,file in updates.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    cd.write(str(TARGET));cd.close();check=media.pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(updates[path]) if path in updates else h),(kind,path)
    boot=check.eltorito_boot_catalog.initial_entry;assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==meta
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_data
    check.close();assert sha(SOURCE)==parent['sha256']
    report=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,source=str(SOURCE),source_sha256=parent['sha256'],changes=changes,
        user_binaries=manifest,unmodified_unmapped_variants=unknown,retained_nonflat_archives=retained,all_other_iso_and_joliet_files_unchanged=True,boot_image_unchanged=True,
        all_matching_cab_members_roundtrip_verified=True,source_preserved=True,signature_policy=parent['signature_policy'],vm_modified=False,live_boot_tested=False)
    (R/'reports/iteration34-iso.json').write_text(json.dumps(report,indent=2)+'\n');print(str(TARGET),report['sha256'],flush=True)
if __name__=='__main__':main()
