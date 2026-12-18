"""Append without pefile.write() normalization of existing PE structures.

generate_checksum() on a fully parsed pefile object serializes parsed import,
delay-import and other structures. Raw preservation requires a checksum over
the actual emitted bytes, not that reserialized view. A fast-load independent
checksum provides an additional cross-check without parsing those directories.
"""
import struct
import direct_386_backend as d
from pe_append_386 import Image as BaseImage

def checksum(raw):
    p=d.pefile.PE(data=raw,fast_load=True);skip=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');value=0
    for off in range(0,len(raw),2):
        if skip<=off<skip+4:continue
        word=raw[off]|(raw[off+1]<<8 if off+1<len(raw) else 0);value+=word;value=(value&0xffff)+(value>>16)
    value=(value&0xffff)+(value>>16);value=(value&0xffff)+(value>>16)
    return (value&0xffff)+len(raw)

class Image(BaseImage):
    def finish(self,entry=None):
        last=self.last;p=self.p;off=last.PointerToRawData+self.start-last.VirtualAddress
        end=off+len(self.blob);new_raw=d.align(end-last.PointerToRawData,p.OPTIONAL_HEADER.FileAlignment)
        out=bytearray(self.raw+bytes(last.PointerToRawData+new_raw-len(self.raw)));out[off:end]=self.blob
        def setf(s,f,v):struct.pack_into('<I',out,s.get_field_absolute_offset(f),v)
        setf(last,'SizeOfRawData',new_raw);setf(last,'Misc_VirtualSize',self.start-last.VirtualAddress+len(self.blob))
        setf(last,'Characteristics',(last.Characteristics|0xe0000060)&~0x02000000);out[last.get_file_offset():last.get_file_offset()+8]=b'.386dir\0'
        setf(p.OPTIONAL_HEADER,'SizeOfImage',d.align(last.VirtualAddress+max(new_raw,self.start-last.VirtualAddress+len(self.blob)),p.OPTIONAL_HEADER.SectionAlignment))
        setf(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+new_raw-last.SizeOfRawData)
        if entry is not None:setf(p.OPTIONAL_HEADER,'AddressOfEntryPoint',entry)
        if self.import_override:
            at,n=self.import_override;setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[1],'VirtualAddress',at);setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[1],'Size',n)
            setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'VirtualAddress',0);setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'Size',0)
        for at,binary in self.patches:
            offset=p.get_offset_from_rva(at);out[offset:offset+len(binary)]=binary
        value=checksum(bytes(out));setf(p.OPTIONAL_HEADER,'CheckSum',value);raw=bytes(out)
        q=d.pefile.PE(data=raw,fast_load=True)
        assert q.OPTIONAL_HEADER.CheckSum==checksum(raw)==q.generate_checksum()
        # q remains a raw/fast view; parsing directories is not needed to check
        # preservation, and no q.write() result is ever emitted.
        for section in p.sections:
            if not section.SizeOfRawData:continue
            before=p.get_data(section.VirtualAddress,section.SizeOfRawData);after=q.get_data(section.VirtualAddress,section.SizeOfRawData)
            allowed=[(at,at+len(data)) for at,data in self.patches]
            assert all(a==b or any(lo<=section.VirtualAddress+n<hi for lo,hi in allowed) for n,(a,b) in enumerate(zip(before,after))),section.Name
        return raw
