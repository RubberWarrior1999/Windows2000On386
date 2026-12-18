"""Fallback process-wide NT file trace, staged only; never a production patch."""
import hashlib,json,struct
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import FAT16
from build_sfc_trace_v59 import pefile,assemble,logger,wrapper,MAGIC,APIS

def main():
    dest=OUT/'persistence/ntdll-trace-staged';dest.mkdir(exist_ok=False)
    fs=FAT16(R/'reports/performance-v58/protected-am386-explorer/disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/NTDLL.DLL')
    finally:fs.close()
    assert hashlib.sha256(raw).hexdigest()=='6ae6e14a32055a951e687afbf55478da3c8cb9ced95850186132e6247b898e5f';(dest/'ntdll-original.dll').write_bytes(raw)
    pe=pefile.PE(data=raw);align=lambda x,a:(x+a-1)//a*a;rva=align(pe.OPTIONAL_HEADER.SizeOfImage,4096);data=rva+0x4000;log=rva+0x1000;raw_at=align(len(raw),pe.OPTIONAL_HEADER.FileAlignment)
    exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder};relocs={e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type};result=bytearray(raw.ljust(raw_at,b'\0')+bytes(0x45000));result[raw_at+0x4000:raw_at+0x4010]=MAGIC;sites=[]
    for api,(ident,argc) in APIS.items():
        if api=='WinVerifyTrust':continue
        at=exports[api];original=pe.get_data(at,14);assert original[0]==0xb8 and original[5:11]==bytes.fromhex('8d542404cd2e') and original[11:]==b'\xc2'+struct.pack('<H',argc*4);assert all(not at<=x<at+14 for x in relocs)
        wr=rva+(ident-1)*0x100;native=rva+0x800+(ident-1)*0x20;asm=wrapper(wr,0,ident,argc,log).replace('call dword ptr [ebx+0]',f'call {native}');code=assemble(asm,wr);assert len(code)<256
        result[raw_at+wr-rva:raw_at+wr-rva+len(code)]=code;result[raw_at+native-rva:raw_at+native-rva+14]=original
        off=pe.get_offset_from_rva(at);result[off:off+5]=b'\xe9'+struct.pack('<i',wr-at-5)
        (dest/(api+'.asm')).write_text(asm);sites.append(dict(api=api,id=ident,argc=argc,export_RVA=at,wrapper_RVA=wr,native_RVA=native,syscall=int.from_bytes(original[1:5],'little'),original=original.hex(),export_aliases=[name for name,a in exports.items() if a==at]))
    asm=logger(data);code=assemble(asm,log);assert len(code)<4096;result[raw_at+log-rva:raw_at+log-rva+len(code)]=code;(dest/'logger.asm').write_text(asm)
    header=pe.sections[-1].get_file_offset()+40;assert header+80<=pe.OPTIONAL_HEADER.SizeOfHeaders and raw[header:header+80]==bytes(80)
    for n,(name,size,va,fo,flags) in enumerate([(b'.59trace',0x4000,rva,raw_at,0x60000020),(b'.59log',0x41000,data,raw_at+0x4000,0xc0000040)]):result[header+n*40:header+(n+1)*40]=struct.pack('<8s6I2HI',name,size,va,size,fo,0,0,0,0,flags)
    def set32(s,k,v):struct.pack_into('<I',result,s.get_field_absolute_offset(k),v)
    struct.pack_into('<H',result,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+2);set32(pe.OPTIONAL_HEADER,'SizeOfImage',data+0x41000);set32(pe.OPTIONAL_HEADER,'SizeOfCode',pe.OPTIONAL_HEADER.SizeOfCode+0x4000);set32(pe.OPTIONAL_HEADER,'SizeOfInitializedData',pe.OPTIONAL_HEADER.SizeOfInitializedData+0x41000)
    set32(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4],'VirtualAddress',0);set32(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4],'Size',0);set32(pe.OPTIONAL_HEADER,'CheckSum',0);q=pefile.PE(data=bytes(result));set32(pe.OPTIONAL_HEADER,'CheckSum',q.generate_checksum());q=pefile.PE(data=bytes(result));assert q.verify_checksum()
    (dest/'ntdll.dll').write_bytes(result);manifest=dict(status='FALLBACK_INSTRUMENT_STAGED_NOT_INSTALLED',source_SHA256=hashlib.sha256(raw).hexdigest(),output_SHA256=sha(dest/'ntdll.dll'),image_base=pe.OPTIONAL_HEADER.ImageBase,log_RVA=data,logger_RVA=log,sites=sites,syscall_numbers_preserved=True,native_result_not_overridden=True,installed=False,guest_validated=False,scope='Six native syscall entry stubs only, with relocated private copies of their exact INT 2Eh sequences. Captures NTOSKRNL file operations in every process loading this NTDLL. Alters module layout and adds post-call user-memory reads; private diagnostic fallback, not a certified replacement or file-protection policy.')
    (dest/'manifest.json').write_text(json.dumps(manifest,indent=2));print('Fallback native trace staged; no guest installation',manifest['output_SHA256'])

if __name__=='__main__':main()
