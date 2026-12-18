"""Hash-selected direct-backend media; preserve v26 and every other ISO file.

Stages exact matching main files and every matching I386 CAB member. Rebuilds
CABs with full member roundtrip verification. No VM or disk image access.
"""
from pathlib import Path,PureWindowsPath
import sys,json,io,hashlib,struct,subprocess,shutil
import direct_386_backend as d
sys.path.insert(0,str(d.R.parent/'xp486-cpuid/tools/python'))
import pycdlib
from build_v24_pci_iso import listing
SOURCE=d.R.parent/'Windows 2000 - 386 installer v26.iso'
TARGET=d.R.parent/'Windows 2000 - 386 installer v31 experimental.iso'
OUT=d.R/'installer-v31';WORK=OUT/'media'
SOURCE_SHA='87e841028cc58c2f98ea6458f18edc0d28c363998102dfa5b6916a42daa4d460'
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(args):
    p=subprocess.run(args,capture_output=True,timeout=600)
    assert p.returncode==0,(args,(p.stdout+p.stderr).decode('cp1252',errors='replace'))
def table(data):
    assert data[:4]==b'MSCF' and 36<=struct.unpack_from('<I',data,8)[0]<=len(data)
    pos=struct.unpack_from('<I',data,16)[0];count=struct.unpack_from('<H',data,28)[0];rows=[];seen=set()
    for _ in range(count):
        assert pos+16<len(data);end=data.index(b'\0',pos+16);attributes=struct.unpack_from('<H',data,pos+14)[0]
        name=data[pos+16:end].decode('utf8' if attributes&0x80 else 'cp1252')
        assert PureWindowsPath(name).name==name and not any(c in name for c in '/\\:"\r\n') and name not in ('.','..') and name.casefold() not in seen,repr(name)
        seen.add(name.casefold());rows.append(dict(name=name,size=struct.unpack_from('<I',data,pos)[0]));pos=end+1
    return rows
def desired():
    r=json.loads((OUT/'direct-drivers.json').read_text());bysha={};names=set()
    for m in r['modules']:
        if m.get('path'):bysha[m['original_sha256']]=Path(m['path']);names.add(m['module'].casefold())
    for name,allowed in {
      'ntoskrnl.exe':['84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152','b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d'],
      'ntkrnlmp.exe':['0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81','251b15a25e13dbe31aff27fce1a7ba2db4422d48415b6e9d8d18a1a836301fd6']}.items():
        names.add(name)
        for h in allowed:bysha[h]=OUT/name
    u=json.loads((OUT/'user-bswap.json').read_text());bysha[u['original_sha256']]=OUT/'ntdll.dll';names.add('ntdll.dll')
    return bysha,names
def prepare():
    assert sha(SOURCE)==SOURCE_SHA and not WORK.exists();WORK.mkdir();(WORK/'main').mkdir();(WORK/'cabinets').mkdir()
    bysha,names=desired();cd=pycdlib.PyCdlib();cd.open(str(SOURCE));rows=[];cabs=[];retained=[]
    for parent,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            path=parent.rstrip('/')+'/'+name;lower=name.casefold()
            if lower.endswith('.cab'):
                buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);payload=buf.getvalue()
                if payload[:4]!=b'MSCF':
                    print('retained non-MSCF archive',path,flush=True);continue
                try:members=table(payload)
                except (AssertionError,ValueError) as ex:
                    retained.append(dict(path=path,reason='Non-flat/unsupported archive retained unchanged: '+str(ex)))
                    print('retained archive',path,str(ex),flush=True);continue
                if not any(x['name'].casefold() in names for x in members):continue
                folder=WORK/'cabinets'/f'cab{len(cabs):02}';folder.mkdir();old=folder/'original';old.mkdir();source=folder/name;source.write_bytes(payload)
                run(['C:/Windows/System32/expand.exe','-F:*',str(source),str(old)])
                actual={p.name.casefold():p for p in old.iterdir() if p.is_file()}
                assert set(actual)=={x['name'].casefold() for x in members}
                hashes={x['name']:sha(actual[x['name'].casefold()]) for x in members}
                assert all(actual[x['name'].casefold()].stat().st_size==x['size'] for x in members)
                cabs.append(dict(iso_path=path,source=str(source),folder=str(folder),members=members,hashes=hashes,source_sha256=d.sha(payload)))
                print('prepared',path,len(members),'members',flush=True)
            else:
                uncompressed=next((n for n in names if lower==n or lower==n[:-1]+'_'),None)
                if not uncompressed:continue
                folder=WORK/'main'/f'file{len(rows):03}';folder.mkdir();src=folder/name
                with src.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path=path)
                if lower.endswith('_'):
                    expanded=folder/uncompressed;run(['C:/Windows/System32/expand.exe',str(src),str(expanded)])
                else:expanded=src
                rows.append(dict(iso_path=path,name=uncompressed,source=str(src),expanded=str(expanded),expanded_sha256=sha(expanded),compressed=lower.endswith('_')))
    cd.close();report=dict(source=str(SOURCE),source_sha256=SOURCE_SHA,main=rows,cabinets=cabs,retained_archives=retained)
    (WORK/'prepared.json').write_text(json.dumps(report,indent=2)+'\n');print('PREPARED',len(rows),len(cabs),flush=True)
def stage():
    assert not TARGET.exists() and sha(SOURCE)==SOURCE_SHA
    state=json.loads((WORK/'prepared.json').read_text());bysha,names=desired();replacements={};changes=[];unknown=[]
    for row in state['main']:
        h=row['expanded_sha256'];assert sha(row['expanded'])==h
        if h not in bysha:
            unknown.append(dict(path=row['iso_path'],sha256=h,reason='No exact-image replacement authorized'));continue
        replacement=bysha[h];assert replacement.is_file()
        if row['compressed']:
            target=Path(row['source']).with_name('new-'+Path(row['source']).name)
            run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(replacement),str(target)])
            verified=target.with_name('verify-'+row['name']);run(['C:/Windows/System32/expand.exe',str(target),str(verified)]);assert sha(verified)==sha(replacement)
        else:target=replacement
        replacements[row['iso_path']]=target;changes.append(dict(path=row['iso_path'],before_sha256=h,after_sha256=sha(replacement)))
    for cab in state['cabinets']:
        folder=Path(cab['folder']);assert sha(cab['source'])==cab['source_sha256'];old=folder/'original';expected={};applied=[]
        lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21',
               '.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=updated.cab',f'.Set DiskDirectoryTemplate="{folder}"',
               f'.Set RptFileName="{folder}/makecab.rpt"',f'.Set InfFileName="{folder}/makecab.inf"']
        for member in cab['members']:
            name=member['name'];source=old/name;h=sha(source);assert h==cab['hashes'][name]
            payload=bysha.get(h,source);expected[name]=sha(payload)
            if payload!=source:applied.append(dict(name=name,before_sha256=h,after_sha256=expected[name]))
            elif name.casefold() in names:unknown.append(dict(path=cab['iso_path']+'/'+name,sha256=h,reason='No exact-image replacement authorized'))
            lines.append(f'"{payload}" "{name}"')
        if not applied:continue
        ddf=folder/'update.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
        output=folder/'updated.cab';verify=folder/'verified';verify.mkdir();run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(verify)])
        actual={p.name:sha(p) for p in verify.iterdir() if p.is_file()};assert actual==expected
        assert {x['name'] for x in table(output.read_bytes())}==set(expected)
        replacements[cab['iso_path']]=output;changes.append(dict(path=cab['iso_path'],members_replaced=applied,members_roundtrip_verified=len(expected),after_sha256=sha(output)))
        print('rebuilt',cab['iso_path'],len(applied),'replacements',flush=True)
    assert all(n in replacements for n in ('/I386/NTOSKRNL.EX_','/I386/NTKRNLMP.EX_','/I386/SP4.CAB'))
    staged=dict(replacements={p:str(v) for p,v in replacements.items()},replacement_sha256={p:sha(v) for p,v in replacements.items()},
                changes=changes,unknown=unknown,binary_sha256={str(p):sha(p) for p in set(bysha.values())})
    (WORK/'staged-updates.json').write_text(json.dumps(staged,indent=2)+'\n');print('STAGED',len(replacements),'files',flush=True)

def assemble():
    assert not TARGET.exists() and sha(SOURCE)==SOURCE_SHA
    for report in ('iteration31-advanced-tests.json','iteration31-regression-tests.json'):
        assert json.loads((d.R/'reports'/report).read_text())['status']=='PASS',report
    staged=json.loads((WORK/'staged-updates.json').read_text());replacements={p:Path(v) for p,v in staged['replacements'].items()}
    for p,v in replacements.items():assert sha(v)==staged['replacement_sha256'][p]
    for p,h in staged['binary_sha256'].items():assert sha(p)==h
    changes=staged['changes'];unknown=staged['unknown']
    cd=pycdlib.PyCdlib();cd.open(str(SOURCE));before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
    boot=cd.eltorito_boot_catalog.initial_entry;meta=(boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)
    with SOURCE.open('rb') as f:f.seek(boot.load_rba*2048);boot_bytes=f.read(boot.sector_count*512)
    # rm_file removes every directory record sharing an inode (notably the
    # three NTDLL paths). Remove first, then recreate every intended path.
    def iso_paths():
        return {parent.rstrip('/')+'/'+name for parent,dirs,files in cd.walk(iso_path='/') for name in files}
    present=iso_paths()
    for path in replacements:
        assert path in before['joliet_path'],'Nonidentical ISO/Joliet mapping needs explicit handling: '+path
        if path in present:
            cd.rm_file(iso_path=path);present=iso_paths()
    removed=set(before['iso_path'])-present
    assert removed==set(replacements),('Unexpected shared-file aliases',sorted(removed-set(replacements)))
    for path,replacement in replacements.items():
        cd.add_file(str(replacement),iso_path=path,joliet_path=path)
    assert shutil.disk_usage(TARGET.parent).free>SOURCE.stat().st_size*2
    cd.write(str(TARGET));cd.close();check=pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' in path:continue
            assert after[path]==(sha(replacements[path]) if path in replacements else h),(kind,path)
    boot=check.eltorito_boot_catalog.initial_entry;assert (boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.system_type,boot.sector_count)==meta
    with TARGET.open('rb') as f:f.seek(boot.load_rba*2048);assert f.read(boot.sector_count*512)==boot_bytes
    check.close();assert sha(SOURCE)==SOURCE_SHA
    result=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,source=str(SOURCE),source_sha256=SOURCE_SHA,
                changes=changes,excluded_exact_variants=unknown,unchanged_files_verified=True,boot_image_unchanged=True,
                vm_modified=False,live_boot_tested=False,signature_policy='Original Microsoft catalogs and original SFC retained; existing Ignore setup policy preserved; fresh-install signature behavior not validated')
    (d.R/'reports/iteration31-iso.json').write_text(json.dumps(result,indent=2)+'\n');print(result['iso'],result['sha256'],flush=True)
if __name__=='__main__':
    prepare() if '--prepare' in sys.argv else stage() if '--stage' in sys.argv else assemble()
