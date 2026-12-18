"""Append resident compatibility data/code without moving original file offsets.

Debug/COFF overlays remain byte-for-byte at their original offsets. They become
unreferenced padding inside the enlarged last section; appended code follows.
This avoids discarding unknown overlays or rewriting debug symbol pointers.
"""
import struct
import direct_386_backend as d

class Image:
    def __init__(self,raw):
        self.raw=raw;self.p=d.pefile.PE(data=raw);self.last=self.p.sections[-1]
        assert self.p.FILE_HEADER.Machine==0x14c and self.p.OPTIONAL_HEADER.Magic==0x10b
        assert not self.p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size,'Embedded certificate requires explicit signature treatment'
        self.start=self.last.VirtualAddress+d.align(max(self.last.Misc_VirtualSize,len(raw)-self.last.PointerToRawData),16)
        self.blob=bytearray();self.import_override=None;self.entry_override=None;self.patches=[]
    def reserve(self,n,alignment=16):
        self.blob+=bytes((-len(self.blob))%alignment);at=self.start+len(self.blob);self.blob+=bytes(n);return at
    def add(self,binary,alignment=16):
        at=self.reserve(len(binary),alignment);self.put(at,binary);return at
    def put(self,at,binary):
        off=at-self.start;assert 0<=off and off+len(binary)<=len(self.blob);self.blob[off:off+len(binary)]=binary
    def import_pointer(self,dll,symbol):
        for descriptor in getattr(self.p,'DIRECTORY_ENTRY_IMPORT',[]):
            if descriptor.dll.lower()==dll.lower().encode():
                for item in descriptor.imports:
                    if item.name==symbol.encode():return item.address-self.p.OPTIONAL_HEADER.ImageBase
        name=self.add(b'\0\0'+symbol.encode()+b'\0',2);dll_rva=self.add(dll.encode()+b'\0',1)
        lookup=self.add(struct.pack('<II',name,0),4);iat=self.add(struct.pack('<II',name,0),4)
        descriptors=b''.join(x.struct.__pack__() for x in getattr(self.p,'DIRECTORY_ENTRY_IMPORT',[]))
        descriptors+=struct.pack('<5I',lookup,0,0,dll_rva,iat)+bytes(20)
        self.import_override=(self.add(descriptors,4),len(descriptors));return iat
    def finish(self,entry=None):
        last=self.last;p=self.p;off=last.PointerToRawData+self.start-last.VirtualAddress
        end=off+len(self.blob);new_raw=d.align(end-last.PointerToRawData,p.OPTIONAL_HEADER.FileAlignment)
        result=bytearray(self.raw+bytes(last.PointerToRawData+new_raw-len(self.raw)))
        result[off:end]=self.blob
        def setf(s,f,v):struct.pack_into('<I',result,s.get_field_absolute_offset(f),v)
        setf(last,'SizeOfRawData',new_raw);setf(last,'Misc_VirtualSize',self.start-last.VirtualAddress+len(self.blob))
        setf(last,'Characteristics',(last.Characteristics|0xe0000060)&~0x02000000)
        result[last.get_file_offset():last.get_file_offset()+8]=b'.386dir\0'
        setf(p.OPTIONAL_HEADER,'SizeOfImage',d.align(last.VirtualAddress+max(new_raw,self.start-last.VirtualAddress+len(self.blob)),p.OPTIONAL_HEADER.SectionAlignment))
        setf(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+new_raw-last.SizeOfRawData)
        if entry is not None:setf(p.OPTIONAL_HEADER,'AddressOfEntryPoint',entry)
        if self.import_override:
            at,n=self.import_override;setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[1],'VirtualAddress',at);setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[1],'Size',n)
            setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'VirtualAddress',0);setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'Size',0)
        for at,binary in self.patches:
            result[p.get_offset_from_rva(at):p.get_offset_from_rva(at)+len(binary)]=binary
        q=d.pefile.PE(data=bytes(result));setf(q.OPTIONAL_HEADER,'CheckSum',q.generate_checksum());q=d.pefile.PE(data=bytes(result));assert q.verify_checksum()
        for old in p.sections:
            if old.SizeOfRawData:
                before=p.get_data(old.VirtualAddress,old.SizeOfRawData);after=q.get_data(old.VirtualAddress,old.SizeOfRawData)
                allowed=[(at,at+len(binary)) for at,binary in self.patches]
                assert all(a==b or any(lo<=old.VirtualAddress+i<hi for lo,hi in allowed) for i,(a,b) in enumerate(zip(before,after))),old.Name
        return bytes(result)

def kernel_initializer(plans,rva,cpu_count_iat=None,cpu_count_rva=None,resume=None,flags_rva=None):
    import rewrite_blocks_386 as blocks
    a=['pushfd','pushad','cld','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'cmp byte ptr fs:[0x138],3','jne done']
    if cpu_count_iat is not None:a += [f'mov eax,[ebx+{cpu_count_iat}]','test eax,eax','jz done','cmp byte ptr [eax],1','jne done']
    else:a += [f'cmp byte ptr [ebx+{cpu_count_rva}],1','jne done']
    assert flags_rva is not None
    # Validate all traces before changing any bytes: traces may share unchanged
    # suffix instructions even though their actual detour prefixes never overlap.
    for n,plan in enumerate(plans):
        skip=f'skip{n}'
        a += [f'mov byte ptr [ebx+{flags_rva+n}],0']
        a += blocks.check_bytes(plan,skip)
        for extra in plan.get('extra_guards',[]):a += blocks.check_bytes(extra,skip)
        a += [f'mov byte ptr [ebx+{flags_rva+n}],1',skip+':']
    for n,plan in enumerate(plans):
        skip=f'apply_skip{n}';size=plan.get('patch_size',plan['window_size'])
        a += [f'cmp byte ptr [ebx+{flags_rva+n}],0',f'je {skip}']
        binary=d.jump(plan['rva'],plan['thunk_rva'],size)
        a += d.restore_instructions(binary,plan['rva'])+[skip+':']
    a += ['done:','popad','popfd']
    a += [f'jmp {resume}' if resume is not None else 'ret']
    binary=d.asm(';'.join(a),rva)
    anchor=next(i for i in d.MD.disasm(binary,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert binary.count(needle)==1
    return binary.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))
