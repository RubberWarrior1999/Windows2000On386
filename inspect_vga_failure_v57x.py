"""Read-only PE/init/relocation evidence for the component that reproduces B4."""
import hashlib,json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension/windows-recovery'
def main():
    pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    records=[]
    for name,path in [('original',R/'expanded/vga.dll'),('modified',O/'native-graphics/vga.dll.before')]:
        raw=path.read_bytes();p=pefile.PE(data=raw);entry=p.OPTIONAL_HEADER.AddressOfEntryPoint
        info=dict(name=name,path=str(path),sha256=hashlib.sha256(raw).hexdigest(),entry=entry,base=p.OPTIONAL_HEADER.ImageBase,size=p.OPTIONAL_HEADER.SizeOfImage,checksum_ok=p.verify_checksum(),
            machine=p.FILE_HEADER.Machine,characteristics=hex(p.FILE_HEADER.Characteristics),subsystem=p.OPTIONAL_HEADER.Subsystem,
            imports=[dict(dll=d.dll.decode(),symbols=[dict(name=i.name.decode() if i.name else None,ordinal=i.ordinal,IAT=i.address-p.OPTIONAL_HEADER.ImageBase) for i in d.imports]) for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])],
            exports=[dict(name=e.name.decode() if e.name else None,RVA=e.address) for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])],
            sections=[dict(name=s.Name.rstrip(b'\0').decode(),RVA=s.VirtualAddress,virtual_size=s.Misc_VirtualSize,raw=s.PointerToRawData,raw_size=s.SizeOfRawData,flags=hex(s.Characteristics)) for s in p.sections],
            relocations=[dict(type=e.type,RVA=e.rva) for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type],
            entry_disassembly=[dict(RVA=i.address,hex=bytes(i.bytes).hex(),assembly=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(entry,800),entry)])
        records.append(info)
    (O/'VGA-static-analysis.json').write_text(json.dumps(records,indent=2))
    for x in records:
        print(x['name'],'ENTRY',hex(x['entry']),'BASE',hex(x['base']),'EXPORTS',x['exports']);print('IMPORTS',x['imports']);print('SECTIONS',x['sections'])
        for i in x['entry_disassembly'][:100]:print(hex(i['RVA']),i['hex'],i['assembly'])
if __name__=='__main__':main()
