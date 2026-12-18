"""Carry the v32 UP kernel into the main payload and SP4 recovery CAB only."""
import io,json,hashlib,shutil,subprocess
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_v24_pci_iso import listing
R=d.R;O=R/'installer-v32';WORK=O/'media'
SOURCE=R.parent/'Windows 2000 - 386 installer v31 experimental.iso'
TARGET=R.parent/'Windows 2000 - 386 installer v32 experimental.iso'
def load(p):return json.loads(Path(p).read_text())
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(args):
    result=subprocess.run(args,capture_output=True,timeout=300)
    assert result.returncode==0,(args,(result.stdout+result.stderr).decode('cp1252',errors='replace'))
def main():
    tests=load(R/'reports/iteration32-cmpxchg-tests.json');engine=load(R/'reports/iteration32-block-engine-tests.json')
    assert tests['status']==engine['status']=='PASS'
    assert sha(O/'ntoskrnl.exe')==tests['kernel_sha256']
    parent=load(R/'reports/iteration31-iso.json');assert sha(SOURCE)==parent['sha256'] and not TARGET.exists() and not WORK.exists()
    assert shutil.disk_usage(TARGET.parent).free>SOURCE.stat().st_size*2
    WORK.mkdir();old=WORK/'original';new=WORK/'rebuilt';verified=WORK/'verified'
    for folder in (old,new,verified):folder.mkdir()
    cd=media.pycdlib.PyCdlib();cd.open(str(SOURCE));cab=WORK/'source-SP4.CAB'
    with cab.open('xb') as f:cd.get_file_from_iso_fp(f,iso_path='/I386/SP4.CAB')
    source_cab=next(x for x in parent['changes'] if x['path']=='/I386/SP4.CAB');assert sha(cab)==source_cab['after_sha256']
    entries=media.table(cab.read_bytes());run(['C:/Windows/System32/expand.exe','-F:*',str(cab),str(old)])
    source_hashes={x['name']:sha(old/x['name']) for x in entries};expected=dict(source_hashes)
    assert sha(old/'ntoskrnl.exe')==tests['delta_proof']['parent_sha256']
    assert sha(old/'ntkrnlmp.exe')==sha(O/'ntkrnlmp.exe')
    lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21',
           '.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=SP4.CAB',f'.Set DiskDirectoryTemplate="{new}"',
           f'.Set RptFileName="{WORK}/cab.rpt"',f'.Set InfFileName="{WORK}/cab.inf"']
    for entry in entries:
        name=entry['name'];payload=O/'ntoskrnl.exe' if name.lower()=='ntoskrnl.exe' else old/name
        expected[name]=sha(payload);lines.append(f'"{payload}" "{name}"')
    ddf=WORK/'cab.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
    rebuilt=new/'SP4.CAB';run(['C:/Windows/System32/expand.exe','-F:*',str(rebuilt),str(verified)])
    assert {p.name:sha(p) for p in verified.iterdir() if p.is_file()}==expected
    assert {e['name'] for e in media.table(rebuilt.read_bytes())}==set(expected)
    changed=[name for name in expected if expected[name]!=source_hashes[name]];assert changed==['ntoskrnl.exe']
    compressed=new/'NTOSKRNL.EX_';run(['C:/Windows/System32/makecab.exe','/D','CompressionType=LZX','/D','CompressionMemory=21',str(O/'ntoskrnl.exe'),str(compressed)])
    roundtrip=WORK/'main-kernel.exe';run(['C:/Windows/System32/expand.exe',str(compressed),str(roundtrip)]);assert sha(roundtrip)==sha(O/'ntoskrnl.exe')
    before={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
    entry=cd.eltorito_boot_catalog.initial_entry;boot_meta=(entry.boot_indicator,entry.boot_media_type,entry.load_segment,entry.system_type,entry.sector_count)
    with SOURCE.open('rb') as f:f.seek(entry.load_rba*2048);boot=f.read(entry.sector_count*512)
    changes={'/I386/NTOSKRNL.EX_':compressed,'/I386/SP4.CAB':rebuilt}
    for path in changes:cd.rm_file(iso_path=path)
    for path,file in changes.items():cd.add_file(str(file),iso_path=path,joliet_path=path)
    cd.write(str(TARGET));cd.close();check=media.pycdlib.PyCdlib();check.open(str(TARGET))
    for kind in ('iso_path','joliet_path'):
        after=listing(check,kind);assert set(after)==set(before[kind])
        for path,h in before[kind].items():
            if 'BOOT.CAT' not in path:assert after[path]==(sha(changes[path]) if path in changes else h),(kind,path)
    entry=check.eltorito_boot_catalog.initial_entry
    assert (entry.boot_indicator,entry.boot_media_type,entry.load_segment,entry.system_type,entry.sector_count)==boot_meta
    with TARGET.open('rb') as f:f.seek(entry.load_rba*2048);assert f.read(entry.sector_count*512)==boot
    check.close();assert sha(SOURCE)==parent['sha256']
    report=dict(status='PASS',iso=str(TARGET),sha256=sha(TARGET),bytes=TARGET.stat().st_size,source=str(SOURCE),source_sha256=parent['sha256'],
       replaced_iso_files={p:sha(file) for p,file in changes.items()},cab_members_verified=len(entries),changed_cab_members=changed,
       kernel_sha256=sha(O/'ntoskrnl.exe'),all_other_iso_and_joliet_files_unchanged=True,boot_image_unchanged=True,source_preserved=True,
       vm_modified=False,live_boot_tested=False,signature_policy=parent['signature_policy'])
    (R/'reports/iteration32-iso.json').write_text(json.dumps(report,indent=2)+'\n');print(str(TARGET),report['sha256'],flush=True)
if __name__=='__main__':main()
