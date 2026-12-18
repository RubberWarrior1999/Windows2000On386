"""Hash-selected ESENT/WinHTTP update over the preserved v32 ISO."""
import json,io,struct,hashlib,subprocess,shutil
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
R=d.R;O=R/'installer-v33';WORK=O/'media'
SOURCE=R.parent/'Windows 2000 - 386 installer v32 experimental.iso'
TARGET=R.parent/'Windows 2000 - 386 installer v33 experimental.iso'
def load(p):return json.loads(Path(p).read_text())
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(args):
    v=subprocess.run(args,capture_output=True,timeout=600)
    assert v.returncode==0,(args,(v.stdout+v.stderr).decode('cp1252',errors='replace'))
def nonflat_names(raw):
    pos=struct.unpack_from('<I',raw,16)[0];n=struct.unpack_from('<H',raw,28)[0];names=[]
    for _ in range(n):
        end=raw.index(b'\0',pos+16);attr=struct.unpack_from('<H',raw,pos+14)[0]
        names.append(raw[pos+16:end].decode('utf8' if attr&0x80 else 'cp1252'));pos=end+1
    return names
def main():
    m=load(O/'user-native-atomics.json');tests=load(R/'reports/iteration33-user-native-tests.json');families=load(R/'reports/iteration33-native-family-tests.json')
    assert tests['status']==families['status']=='PASS'
    for row in tests['modules']:assert row['sha256']==sha(O/'user'/row['module'])
    parent=load(R/'reports/iteration32-iso.json');assert sha(SOURCE)==parent['sha256'] and not TARGET.exists() and not WORK.exists()
    WORK.mkdir();bysha={row['original_sha256']:Path(row['path']) for row in m['modules']};names={row['module'] for row in m['modules']}
    cd=media.pycdlib.PyCdlib();cd.open(str(SOURCE));updates={};changes=[];found=set();unmatched=[];retained=[]
    for directory,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=directory.rstrip('/')+'/'+name;lower=name.lower()
            if lower.endswith('.cab'):
                b=io.BytesIO();cd.get_file_from_iso_fp(b,iso_path=path);payload=b.getvalue()
                if payload[:4]!=b'MSCF':continue
                try:entries=media.table(payload)
                except (ValueError,AssertionError):
                    matched=[n for n in nonflat_names(payload) if PureWindowsPath(n).name.lower() in names];assert not matched,(path,matched)
                    retained.append(path);continue
                if not any(e['name'].lower() in names for e in entries):continue
                folder=WORK/f'cab-{len(changes):02}';folder.mkdir();old=folder/'original';old.mkdir();new=folder/'rebuilt';new.mkdir();verified=folder/'verified';verified.mkdir()
                source=folder/'source.cab';source.write_bytes(payload);run(['C:/Windows/System32/expand.exe','-F:*',str(source),str(old)])
                expected={};applied=[];lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0',
                    '.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{new}"',f'.Set RptFileName="{folder}/cab.rpt"',f'.Set InfFileName="{folder}/cab.inf"']
                for e in entries:
                    file=old/e['name'];assert file.stat().st_size==e['size'];h=sha(file);target=bysha.get(h,file);expected[e['name']]=sha(target)
                    if target!=file:applied.append(dict(name=e['name'],before_sha256=h,after_sha256=expected[e['name']]));found.add(h)
                    elif e['name'].lower() in names:unmatched.append(dict(path=path+'/'+e['name'],sha256=h))
                    lines.append(f'"{target}" "{e["name"]}"')
                if not applied:continue
                ddf=folder/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
                output=new/'updated.cab';run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(verified)])
                assert {p.name:sha(p) for p in verified.iterdir() if p.is_file()}==expected
                assert {x['name'] for x in media.table(output.read_bytes())}==set(expected)
                updates[path]=output;changes.append(dict(path=path,members=applied,verified_members=len(entries),sha256=sha(output)));print('CAB',path,len(applied),'PASS',flush=True)
                continue
            target_name=next((n for n in names if lower in (n,n[:-1]+'_')),None)
            if target_name is None:continue
            folder=WORK/f'file-{len(changes):02}';folder.mkdir();source=folder/name
            with source.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
            if lower.endswith('_'):
                unpacked=folder/target_name;run(['C:/Windows/System32/expand.exe',str(source),str(unpacked)])
            else:unpacked=source
            h=sha(unpacked)
            if h not in bysha:unmatched.append(dict(path=path,sha256=h));continue
            if lower.endswith('_'):
                output=folder/('new-'+name);run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(bysha[h]),str(output)])
                check=folder/('verify-'+target_name);run(['C:/Windows/System32/expand.exe',str(output),str(check)]);assert sha(check)==sha(bysha[h])
            else:output=bysha[h]
            updates[path]=output;found.add(h);changes.append(dict(path=path,before_sha256=h,after_sha256=sha(bysha[h]),payload_sha256=sha(output)))
            print('Main',path,'PASS',flush=True)
    assert found==set(bysha) and not unmatched,(found,unmatched)
    before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')};boot=cd.eltorito_boot_catalog.initial_entry
    metadata=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with SOURCE.open('rb') as f:f.seek(boot.load_rba*2048);boot_data=f.read(boot.sector_count*512)
    def paths():return {folder.rstrip('/')+'/'+name for folder,dirs,files in cd.walk(iso_path='/') for name in files}
    present=paths()
    for path in updates:
        assert path in before['joliet_path']
        if path in present:cd.rm_file(iso_path=path);present=paths()
    assert set(before['iso_path'])-present==set(updates)
    for path,file in updates.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    assert shutil.disk_usage(TARGET.parent).free>SOURCE.stat().st_size*2
    cd.write(str(TARGET));cd.close();check=media.pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(updates[path]) if path in updates else h),(kind,path)
    boot=check.eltorito_boot_catalog.initial_entry;assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==metadata
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_data
    check.close();assert sha(SOURCE)==parent['sha256']
    report=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,source=str(SOURCE),source_sha256=parent['sha256'],changes=changes,
        unmatched_variants=unmatched,retained_nonflat_archives=retained,all_other_iso_and_joliet_files_unchanged=True,boot_image_unchanged=True,
        kernels_and_driver_cab_unchanged=True,vm_modified=False,live_boot_tested=False,signature_policy=parent['signature_policy'])
    (R/'reports/iteration33-iso.json').write_text(json.dumps(report,indent=2)+'\n');print(str(TARGET),report['sha256'],flush=True)
if __name__=='__main__':main()
