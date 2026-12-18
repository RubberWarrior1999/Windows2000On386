"""Experimental source-bound replacement of the incompatible VGA import."""
import hashlib,json,struct
from direct_386_backend import asm,align
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import R,O
OUT=O/'engquery';OUT.mkdir(exist_ok=True)

def main():
    pe=dependency('pefile');source=O/'native-graphics/vga.dll.before';raw=bytearray(source.read_bytes());p=pe.PE(data=bytes(raw))
    assert hashlib.sha256(raw).hexdigest()=='3f3b1459168f3212525210a33659f03ea5787903eb9a8b7db1eefb9a38683667'
    winraw=(R/'expanded/win32k.sys').read_bytes();win=pe.PE(data=winraw);export=next(e for e in win.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'EngQuerySystemAttribute')
    assert export.address==0xb24eb and win.get_data(export.address,3)==bytes.fromhex('558bec')
    assert win.get_data(0xb253d,3)==bytes.fromhex('c20800')
    assert [(d.dll.lower(),[i.name for i in d.imports]) for d in p.DIRECTORY_ENTRY_IMPORT][1]==(b'ntoskrnl.exe',[b'KeNumberProcessors'])
    first,second=p.DIRECTORY_ENTRY_IMPORT;last=p.sections[-1];assert last.Name.startswith(b'.386dir')
    assert last.VirtualAddress==last.PointerToRawData and last.PointerToRawData+last.SizeOfRawData==len(raw)
    hint=align(len(raw),2);name=struct.pack('<H',export.ordinal)+b'EngQuerySystemAttribute\0'
    # The PE hint is an export-name-table index, not an ordinal. Zero is a
    # harmless lookup hint; the loader resolves the full name.
    name=b'\0\0'+name[2:];state=align(hint+len(name),16);stub=state+32
    assembly=f'''push 0; lea eax,[esp]; push eax; push 2; call dword ptr [ebx+0x15ab8];
      mov dword ptr [ebx+{state}],eax; pop edx; mov dword ptr [ebx+{state+4}],edx;
      movzx ecx,byte ptr fs:[0x138]; mov dword ptr [ebx+{state+8}],ecx;
      test eax,eax; jz 0x15eb9; cmp edx,1; jne 0x15eb9; cmp ecx,3; jne 0x15eb9;
      mov dword ptr [ebx+{state+12}],1; jmp 0x15b44'''
    code=asm(assembly,stub);end=align(stub+len(code),p.OPTIONAL_HEADER.FileAlignment);raw.extend(bytes(end-len(raw)))
    raw[hint:hint+len(name)]=name;raw[stub:stub+len(code)]=code
    struct.pack_into('<I',raw,second.struct.get_field_absolute_offset('Name'),first.struct.Name)
    for at in [second.struct.OriginalFirstThunk,second.struct.FirstThunk]:struct.pack_into('<I',raw,p.get_offset_from_rva(at),hint)
    hook=0x15b1f;oldhook=bytes(raw[hook:hook+8]);assert oldhook.hex()=='64803d3801000003'
    # Only a five-byte branch replaces the old guard entry; the remaining old
    # bytes are unreachable. Existing operations, helpers and their RVA stay put.
    raw[hook:hook+5]=asm('jmp '+hex(stub),hook);assert len(raw[hook:hook+5])==5
    for field,value in [('Misc_VirtualSize',end-last.VirtualAddress),('SizeOfRawData',end-last.PointerToRawData)]:
        struct.pack_into('<I',raw,last.get_field_absolute_offset(field),value)
    struct.pack_into('<I',raw,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(end,p.OPTIONAL_HEADER.SectionAlignment))
    q=pe.PE(data=bytes(raw));struct.pack_into('<I',raw,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum());q=pe.PE(data=bytes(raw))
    assert q.verify_checksum() and all(d.dll.lower()==b'win32k.sys' for d in q.DIRECTORY_ENTRY_IMPORT)
    assert [i.name for i in q.DIRECTORY_ENTRY_IMPORT[0].imports]==[i.name for i in first.imports]
    assert q.DIRECTORY_ENTRY_IMPORT[1].imports[0].name==b'EngQuerySystemAttribute'
    assert q.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
    reloc=lambda obj:{(e.type,e.rva) for block in obj.DIRECTORY_ENTRY_BASERELOC for e in block.entries}
    assert reloc(q)==reloc(p)
    (OUT/'vga.dll').write_bytes(raw)
    manifest=dict(status='EXPERIMENTAL_BUILT_PENDING_VALIDATION',source=str(source),source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),sha256=hashlib.sha256(raw).hexdigest(),
      WIN32K_sha256=hashlib.sha256(winraw).hexdigest(),export=dict(name='EngQuerySystemAttribute',RVA=export.address,ordinal=export.ordinal,capability=2,ABI='BOOL stdcall (DWORD, PDWORD), ret8'),
      hook_RVA=hook,old_hook_bytes=oldhook.hex(),hook_bytes=raw[hook:hook+5].hex(),stub_RVA=stub,stub_hex=code.hex(),stub_assembly=assembly,
      state_RVA=state,state_fields=['BOOL_success','processor_count','CPU_level','UP386_patch_path_entered'],query_IAT_RVA=0x15ab8,hint_name_RVA=hint,
      imports=[dict(dll=d.dll.decode(),symbols=[i.name.decode() for i in d.imports]) for d in q.DIRECTORY_ENTRY_IMPORT],
      duplicate_WIN32K_descriptors='Retain the original 26 IAT slots and reuse the separate new slot. Actual loader test required; no original import operand is retargeted.',
      query_once_on_all_CPU_profiles=True,selection='Query succeeds AND count==1 AND CPUlevel==3; otherwise original native route',
      failure_policy='No arithmetic/BSWAP detour activation. Preserve original driver entry and original existing fallback infrastructure; no assertion that native BSWAP can execute on a bare 386 without its fallback.',
      added_bytes=len(raw)-len(source.read_bytes()),relocations_changed=0,existing_section_permissions_changed=False,loader_restriction_changed=False,
      original_DDI_entry_RVA=0x4692,existing_selector_patch_body=0x15b44,native_restore_tail=0x15eb9,production_promoted=False,ISO_changes=0)
    (OUT/'manifest.json').write_text(json.dumps(manifest,indent=2));print('ENGQUERY VGA BUILT',manifest['sha256'],'added',manifest['added_bytes'],'bytes',flush=True)

if __name__=='__main__':main()
