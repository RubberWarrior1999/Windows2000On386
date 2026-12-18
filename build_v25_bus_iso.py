"""Carry the verified root PCI binding into reproducible install media."""
from pathlib import Path
import sys,io,json,hashlib,re,shutil
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib
from build_v24_pci_iso import listing
SRC=R.parent/'Windows 2000 - 386 installer v24 experimental.iso'
DST=R.parent/'Windows 2000 - 386 installer v25 experimental.iso'
OUT=R/'installer-v25'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert SRC.is_file()
if '--rebuild-with-isa' in sys.argv:
    previous=json.loads((R/'reports/iteration25-bus-iso.json').read_text())
    assert sha(DST)==previous['iso_sha256']
    preserve=R/'reports/v25-media-before-isa'
    preserve.mkdir(exist_ok=False)
    (preserve/'report.json').write_text(json.dumps(previous,indent=2)+'\n')
    for path in OUT.iterdir():
        assert path.is_file()
        shutil.copy2(path,preserve/path.name)
    assert DST.resolve().parent==R.parent.resolve() and DST.name=='Windows 2000 - 386 installer v25 experimental.iso'
    DST.unlink()
else:
    assert not DST.exists() and not OUT.exists()
assert shutil.disk_usage(R).free>SRC.stat().st_size+64*1024**2
OUT.mkdir(exist_ok=True)
source_hash=sha(SRC)
cd=pycdlib.PyCdlib();cd.open(str(SRC))
old={kind:listing(cd,kind) for kind in ('iso_path','joliet_path')}
patched={}
for name in ('HIVESYS.INF','TXTSETUP.SIF'):
    p='/I386/'+name;buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=p)
    raw=buf.getvalue();text=raw.decode('cp1252')
    (OUT/(name+'.before')).write_bytes(raw)
    if name=='HIVESYS.INF':
        assert 'criticaldevicedatabase\\*pnp0a03' not in text.lower()
        pos=text.index('[AddReg]')+len('[AddReg]')
        extra='\r\n; v25: bind the firmware PCI root before mounting the boot disk.\r\n'
        for ident,service in [('*pnp0a03','PCI'),('pci#cc_0601','isapnp'),('pci#cc_0602','isapnp')]:
            key='\\'.join(('SYSTEM','CurrentControlSet','Control','CriticalDeviceDatabase',ident))
            for field,value in [('Service',service),('ClassGUID','{4D36E97D-E325-11CE-BFC1-08002BE10318}')]:
                extra+=f'HKLM,"{key}","{field}",0x00000000,"{value}"\r\n'
        text=text[:pos]+extra+text[pos:]
    else:
        text,n=re.subn(r'(?im)^\*PNP0A03\s*=\s*"pci"\s*$',
                       '*PNP0A03 = "pci",{4D36E97D-E325-11CE-BFC1-08002BE10318}',text)
        assert n==1
        for ident in ('0601','0602'):
            text,n=re.subn(r'(?im)^PCI\\CC_'+ident+r'\s*=\s*"isapnp"\s*$',
                           'PCI\\\\CC_'+ident+' = "isapnp",{4D36E97D-E325-11CE-BFC1-08002BE10318}',text)
            assert n==1
    path=OUT/name;path.write_bytes(text.encode('cp1252'));patched[p]=path
e=cd.eltorito_boot_catalog.initial_entry
meta=(e.boot_indicator,e.boot_media_type,e.load_segment,e.system_type,e.sector_count)
with SRC.open('rb') as f:f.seek(e.load_rba*2048);boot=f.read(e.sector_count*512)
for p,path in patched.items():cd.rm_file(iso_path=p);cd.add_file(str(path),iso_path=p,joliet_path=p)
cd.write(str(DST));cd.close()
check=pycdlib.PyCdlib();check.open(str(DST))
for kind in ('iso_path','joliet_path'):
    actual=listing(check,kind)
    assert set(actual)==set(old[kind])
    for p,path in patched.items():assert actual[p]==sha(path)
    assert {p:v for p,v in actual.items() if p not in patched and 'BOOT.CAT' not in p}=={p:v for p,v in old[kind].items() if p not in patched and 'BOOT.CAT' not in p}
e=check.eltorito_boot_catalog.initial_entry
assert (e.boot_indicator,e.boot_media_type,e.load_segment,e.system_type,e.sector_count)==meta
with DST.open('rb') as f:f.seek(e.load_rba*2048);assert f.read(e.sector_count*512)==boot
check.close();assert sha(SRC)==source_hash
report={'utc':datetime.now(timezone.utc).isoformat(),'iteration':25,'source_iso':str(SRC),
        'source_sha256':source_hash,'iso':str(DST),'iso_sha256':sha(DST),'bytes':DST.stat().st_size,
        'changes':{p:sha(path) for p,path in patched.items()},
        'all_other_iso_and_joliet_files_unchanged':True,'boot_image_unchanged':True,
        'kernel_and_cabinets_unchanged':True,'installed_disk_patch_tested_on_intel':True,
        'fresh_install_from_this_iso_tested':False,'mouse_fixed':False}
(R/'reports/iteration25-bus-iso.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
