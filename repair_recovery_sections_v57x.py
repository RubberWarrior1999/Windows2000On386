"""Build a header-only resource/code/data split in a disposable kernel copy.

No binary in installer-v41/v47/v57 or an ISO is changed. Boot compatibility
of the shorter optional header remains an experimental validation obligation.
"""
import hashlib,json,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent
O=R/'reports/performance-v57/extension/windows-recovery'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def build():
    pefile=dependency('pefile')
    before=(O/'native-original-control/ntoskrnl.before.bin').read_bytes()
    original=(R/'expanded/ntoskrnl.exe').read_bytes()
    assert sha(before)=='9ed5a4527806344f1d878a5beec7a9deef1262bdc213fcc2e0a1929b4ccab7aa'
    assert sha(original)=='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152'
    pe=pefile.PE(data=before);native=pefile.PE(data=original)
    nt=pe.DOS_HEADER.e_lfanew;optional=nt+24;oldtable=optional+224
    assert pe.FILE_HEADER.SizeOfOptionalHeader==224 and len(pe.sections)==21
    assert pe.OPTIONAL_HEADER.NumberOfRvaAndSizes==16
    assert all(d.VirtualAddress==d.Size==0 for d in pe.OPTIONAL_HEADER.DATA_DIRECTORY[13:])
    assert pe.OPTIONAL_HEADER.SectionAlignment==pe.OPTIONAL_HEADER.FileAlignment==64
    assert pe.sections[0].PointerToRawData==0x540
    sections=[before[oldtable+40*n:oldtable+40*(n+1)] for n in range(21)]
    resources=native.sections[19];merged=pe.sections[19]
    assert resources.Name.rstrip(b'\0')==b'.rsrc' and merged.Name.rstrip(b'\0')==b'.386fix'
    start=resources.VirtualAddress;end=start+resources.SizeOfRawData
    assert (start,end)==(0x165f80,0x18ec00)
    assert before[start:end]==original[start:end]
    stats=0x39fc00;reloc=0x39fd00
    assert pe.sections[20].VirtualAddress==reloc
    assert merged.VirtualAddress+merged.SizeOfRawData==reloc
    def section(name,start,size,flags):
        return struct.pack('<8sIIIIIIHHI',name,size,start,size,start,0,0,0,0,flags)
    replacement=sections[:19]+[resources.__pack__(),section(b'.386fix',end,stats-end,0x68000020),section(b'.386dat',stats,reloc-stats,0xc8000040),sections[20]]
    raw=bytearray(before)
    struct.pack_into('<H',raw,nt+6,len(replacement))
    struct.pack_into('<H',raw,nt+20,200)
    struct.pack_into('<I',raw,optional+92,13)
    table=optional+200;assert table+40*len(replacement)==0x540
    raw[table:0x540]=b''.join(replacement)
    parsed=pefile.PE(data=bytes(raw));struct.pack_into('<I',raw,optional+64,parsed.generate_checksum())
    after=bytes(raw);parsed=pefile.PE(data=after)
    assert parsed.verify_checksum() and len(parsed.sections)==23
    assert after[0x540:]==before[0x540:]
    assert parsed.OPTIONAL_HEADER.SizeOfImage==pe.OPTIONAL_HEADER.SizeOfImage
    assert parsed.OPTIONAL_HEADER.AddressOfEntryPoint==pe.OPTIONAL_HEADER.AddressOfEntryPoint
    assert parsed.OPTIONAL_HEADER.ImageBase==pe.OPTIONAL_HEADER.ImageBase
    assert parsed.get_memory_mapped_image()[0x540:]==pe.get_memory_mapped_image()[0x540:]
    assert [(x.type,x.rva) for b in pe.DIRECTORY_ENTRY_BASERELOC for x in b.entries]==[(x.type,x.rva) for b in parsed.DIRECTORY_ENTRY_BASERELOC for x in b.entries]
    for a,b in zip(pe.OPTIONAL_HEADER.DATA_DIRECTORY[:13],parsed.OPTIONAL_HEADER.DATA_DIRECTORY):assert a.VirtualAddress==b.VirtualAddress and a.Size==b.Size
    out=O/'section-repair';out.mkdir(exist_ok=True);target=out/'ntoskrnl.exe';target.write_bytes(after)
    report=dict(status='HEADER_SPLIT_BUILT_BOOT_AND_BINDINGS_PENDING',source_sha256=sha(before),output_sha256=sha(after),output=str(target),checksum=parsed.OPTIONAL_HEADER.CheckSum,
        code_data_relocation_bytes_unchanged=True,original_resources_restored=True,original_resource_flags=hex(resources.Characteristics),
        optional_header_bytes=200,directories=13,removed_directories='Only absent entries 13,14,15; IAT index12 preserved',
        sections=[dict(name=s.Name.rstrip(b'\0').decode(),RVA=s.VirtualAddress,size=s.Misc_VirtualSize,flags=hex(s.Characteristics)) for s in parsed.sections],
        caveat='Code/statistics share a 4KiB page because the original image uses 64-byte sections; no W^X or security certification is inferred.',
        CR0_WP_disabled=False,ISO_modified=False,strict_reference_modified=False,bindings_pending=True,
        specification='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format')
    (out/'manifest.json').write_text(json.dumps(report,indent=2));print('HEADER SPLIT VERIFIED',sha(after),hex(parsed.OPTIONAL_HEADER.CheckSum),flush=True)
if __name__=='__main__':build()
