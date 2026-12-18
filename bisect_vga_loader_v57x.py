"""Native-CPU diagnostic ablations only; never a 386 replacement driver."""
import hashlib,json,shutil,struct,sys
from pathlib import Path
import recover_windows_v57x as recovery
from portable_arithmetic_proofs_v56 import dependency

def main(mode):
    assert mode in ('original-entry','original-entry-no-ntos','selector-no-ntos')
    pefile=dependency('pefile');O=recovery.O;R=recovery.R
    base=O/'native-functional-baseline';case=O/'graphics-bisection'/('vga-'+mode)
    case.mkdir(parents=True,exist_ok=False);vm=case/'vm';vm.mkdir()
    source=(O/'native-graphics/vga.dll.before').read_bytes();p=pefile.PE(data=source)
    raw=bytearray(source);edits=[]
    if mode.startswith('original-entry'):
        at=p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint')
        struct.pack_into('<I',raw,at,0x4692);edits.append(dict(kind='entry',offset=at,value=0x4692))
    if mode.endswith('no-ntos'):
        assert [d.dll.lower() for d in p.DIRECTORY_ENTRY_IMPORT]==[b'win32k.sys',b'ntoskrnl.exe']
        d=p.DIRECTORY_ENTRY_IMPORT[1];at=d.struct.get_file_offset()
        assert [i.name for i in d.imports]==[b'KeNumberProcessors']
        raw[at:at+20]=bytes(20);edits.append(dict(kind='terminate-import-descriptors',offset=at,size=20))
    q=pefile.PE(data=bytes(raw));at=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',raw,at,q.generate_checksum());assert pefile.PE(data=bytes(raw)).verify_checksum()
    (case/'vga.dll').write_bytes(raw)
    manifest=json.loads((base/'checkpoint.json').read_text())
    digest=recovery.locked_copy(base/'disk.img',vm/'disk.img');assert digest==manifest['disk_sha256']
    shutil.copyfile(base/'86box.cfg',vm/'86box.cfg');shutil.copytree(base/'nvr',vm/'nvr')
    change=recovery.install(vm/'disk.img','/WINNT.1/SYSTEM32/VGA.DLL',bytes(raw))
    plan=dict(mode=mode,base_sha256=digest,source_sha256=hashlib.sha256(source).hexdigest(),edits=edits,change=change,
      diagnostic_only=True,integration_approved=False,valid_for_386=False,
      limitation='Native WinChip control only. Removed import is not a valid UP guard implementation for 386.',
      arithmetic_v57_added=False,other_graphics='original',ISO_changed=False)
    (case/'plan.json').write_text(json.dumps(plan,indent=2));recovery.VM=vm
    label='v57x-vga-'+mode;recovery.run(label,240)
    result=json.loads((R/'reports'/label/'result.json').read_text())
    explorer=any(p['name'].lower()=='explorer.exe' for p in result.get('processes',[]))
    verdict='EXPLORER_OBSERVED' if explorer and result.get('bugcheck',['?'])[0]=='0x0' else 'STOP_B4_REPRODUCED' if result.get('bugcheck',['?'])[0]=='0xb4' else 'OTHER_FAILURE_OR_TIMEOUT'
    (case/'result.json').write_text(json.dumps(dict(verdict=verdict,plan=plan,boot=result),indent=2))
    print(mode,verdict,flush=True)

if __name__=='__main__':main(sys.argv[1])
