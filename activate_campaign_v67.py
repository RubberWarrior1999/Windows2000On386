"""Activate a declared small payload on the archived/reset working slot only."""
import hashlib,json,sys
from pathlib import Path
from v67_common import *
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit
from portable_arithmetic_proofs_v56 import dependency

def main(name,from_archive=None):
    assert name.replace('-','').isalnum();folder=OUT/name;build=json.loads((folder/'build.json').read_text());admit(32<<20)
    if from_archive:
        assert name=='native-confirmation' and from_archive.replace('-','').isalnum()
        parent=OUT/'slot-archives'/(from_archive+'.json');record=json.loads(parent.read_text());assert record['roundtrip_verified'] and sha(WORK/'disk.img')==record['disk_SHA256']
        pre=qualify(WORK/'disk.img',require_clean=False);assert pre['status']=='PASS_REFERENCE_GATES'
        assert build['parent_case']=='original-boot/run05' and build['expected_phases']==[1,3]
        build.update(preserved_parent_archive=str(parent),allow_native_autochk_dirty_input=not pre['gates']['clean_volume'])
        (folder/'input-reference-gates.json').write_text(json.dumps(pre,indent=2))
    else:assert sha(WORK/'disk.img')==REFERENCE_SHA
    fs=FAT16(WORK/'disk.img')
    try:
        before=audit(fs,hashes=True);startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
        for path,digest in build.get('expected_persistent_file_receipts',{}).items():assert hashlib.sha256(fs.content(path)).hexdigest()==digest
        for item in dependency('pefile').PE(build['executable']).DIRECTORY_ENTRY_IMPORT:
            exports={e.name for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+item.dll.decode())).DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(i.name in exports for i in item.imports)
    finally:fs.close()
    files=[dict(path=startup,source=build.get('startup_payload',dict(path=build['executable']))['path'],SHA256=build.get('startup_payload',dict(SHA256=build['exe_sha256']))['SHA256'])]+build.get('extra_files',[]);changes=[]
    for row in files:
        source=Path(row['source']);assert sha(source)==row['SHA256'];changes.append(install(WORK/'disk.img',row['path'],source.read_bytes()))
    fs=FAT16(WORK/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected.update({r['path']:r['SHA256'] for r in files});assert expected==after['logical_file_SHA256']
    finally:fs.close()
    gate=qualify(WORK/'disk.img',require_clean=not build.get('allow_native_autochk_dirty_input',False));assert gate['status']=='PASS_REFERENCE_GATES';(folder/'activation-gate.json').write_text(json.dumps(gate,indent=2));build.update(startup=startup,expected_disk_SHA256=sha(WORK/'disk.img'));(folder/'active-build.json').write_text(json.dumps(build,indent=2));(folder/'activation.json').write_text(json.dumps(dict(changes=changes,all_other_logical_files_unchanged=True,reference_unchanged=True,protected_source_not_attached=True),indent=2));print('V67_CAMPAIGN_ACTIVATED',name,flush=True)

if __name__=='__main__':main(*sys.argv[1:])
