"""Private, policy-preserving SFC call trace. Never installed in a reference."""
import hashlib,json,struct
from build_sfc_policy_v18 import R,pefile,assemble,Cs,CS_ARCH_X86,CS_MODE_32
OUT=R/'reports/performance-v59/persistence/sfc-trace-r2'
SOURCE=R/'reports/xp-vs-w2k-sfc-20261013T023640Z/w2k-WINNT.1_SYSTEM32_SFC.DLL'
MAGIC=b'W2K59SFC-TRACE01'
assert len(MAGIC)==16
APIS={'NtCreateFile':(1,11),'NtOpenFile':(2,6),'NtWriteFile':(3,9),'NtSetInformationFile':(4,5),'NtDeleteFile':(5,1),'NtClose':(6,1),'WinVerifyTrust':(7,3)}

def logger(data):
    # Called inside PUSHFD/PUSHAD, original EBP frame and module base EBX.
    # EDX=API id, EAX=native result. No policy or native result is changed.
    a=[f'lea edi,[ebx+{data}]; mov ecx,1; xchg [edi+16],ecx; test ecx,ecx; jnz dropped',
       'push eax; push edx; xor esi,esi; xor ecx,ecx',
       'cmp edx,7; je trust; cmp edx,3; je handle; cmp edx,6; je handle; cmp edx,4; je info',
       'test eax,eax; jnz unlock; mov esi,[ebp+16]; cmp edx,5; jne object; mov esi,[ebp+8]',
       'object: test esi,esi; jz unlock; mov esi,[esi+8]; test esi,esi; jz unlock; movzx ecx,word ptr [esi]; mov esi,[esi+4]; jmp match',
       'info: cmp dword ptr [ebp+24],10; jne handle; test eax,eax; jnz handle; mov esi,[ebp+16]; test esi,esi; jz unlock; mov ecx,[esi+8]; add esi,12; jmp match',
       'trust: mov esi,[ebp+16]; test esi,esi; jz unlock; cmp dword ptr [esi],0x2c; jb unlock; mov ecx,[esi+20]; mov esi,[esi+24]; test esi,esi; jz unlock; cmp ecx,1; je trustfile; cmp ecx,2; jne unlock; mov esi,[esi+16]; jmp trustscan',
       'trustfile: mov esi,[esi+4]',
       'trustscan: test esi,esi; jz unlock; xor ecx,ecx',
       'trustloop: cmp ecx,520; jae unlock; cmp word ptr [esi+ecx],0; je match; add ecx,2; jmp trustloop',
       'handle: mov eax,[ebp+8]; test eax,eax; jz unlock; push ecx; xor ecx,ecx',
       'findhandle: cmp eax,[edi+64+ecx*4]; je foundhandle; inc ecx; cmp ecx,32; jb findhandle; pop ecx; jmp unlock',
       'foundhandle: cmp edx,6; jne foundready; cmp dword ptr [esp+8],0; jne foundready; mov dword ptr [edi+64+ecx*4],0',
       'foundready: pop ecx; xor esi,esi; xor ecx,ecx; jmp record',
       'match: test esi,esi; jz unlock; cmp ecx,24; jb unlock; test ecx,1; jnz unlock; cmp ecx,520; ja unlock; push ecx; push esi; lea esi,[esi+ecx-24]']
    for n,c in enumerate('ntoskrnl.exe'):
        a.append(f'movzx eax,word ptr [esi+{n*2}]; or eax,32; cmp eax,{ord(c)|32}; jne nomatch')
    a+=['pop esi; pop ecx; cmp edx,7; je record; cmp edx,5; je record; cmp edx,4; je renamehandle',
        'mov eax,[ebp+8]; mov eax,[eax]; jmp remember',
        'renamehandle: mov eax,[ebp+8]',
        'remember: push ecx; xor ecx,ecx',
        'rememberloop: cmp [edi+64+ecx*4],eax; je remembered; cmp dword ptr [edi+64+ecx*4],0; je storeslot; inc ecx; cmp ecx,32; jb rememberloop; inc dword ptr [edi+28]; jmp remembered',
        'storeslot: mov [edi+64+ecx*4],eax',
        'remembered: pop ecx; jmp record',
        'nomatch: pop esi; pop ecx; jmp unlock',
        'record: mov eax,[edi+20]; cmp eax,512; jae overflow; shl eax,9; lea ebx,[edi+eax+4096]; mov [ebx+4],edx',
        'mov eax,fs:[0x20]; mov [ebx+8],eax; mov eax,fs:[0x24]; mov [ebx+12],eax; mov eax,[esp+4]; mov [ebx+16],eax; mov eax,[ebp+4]; mov [ebx+20],eax; mov [ebx+72],ecx',
        'push esi; push ecx; mov ecx,1; cmp edx,1; jne notcreate; mov ecx,11; jmp argc',
        'notcreate: cmp edx,2; jne notopen; mov ecx,6; jmp argc',
        'notopen: cmp edx,3; jne notwrite; mov ecx,9; jmp argc',
        'notwrite: cmp edx,4; jne notinfo; mov ecx,5; jmp argc',
        'notinfo: cmp edx,7; jne argc; mov ecx,3',
        'argc: mov [ebx+24],ecx; xor esi,esi',
        'copyargs: mov eax,[ebp+8+esi*4]; mov [ebx+28+esi*4],eax; inc esi; cmp esi,ecx; jb copyargs; pop ecx; pop esi',
        'cmp ecx,400; jbe copypath; mov ecx,400',
        'copypath: mov [ebx+76],ecx; test ecx,ecx; jz commit; xor edx,edx',
        'pathloop: mov ax,[esi+edx]; mov [ebx+80+edx],ax; add edx,2; cmp edx,ecx; jb pathloop',
        'commit: mov eax,[edi+20]; inc eax; mov [ebx],eax; mov [edi+20],eax; jmp unlock',
        'overflow: inc dword ptr [edi+24]',
        'unlock: add esp,8; mov dword ptr [edi+16],0; ret',
        'dropped: lock inc dword ptr [edi+24]; ret']
    return ';\n'.join(a)

def wrapper(rva,iat,ident,argc,log):
    a='push ebp; mov ebp,esp; push ebx; pushfd; call anchor; anchor: pop ebx; sub ebx,0x12345678; '
    a+='; '.join(f'push dword ptr [ebp+{8+4*i}]' for i in reversed(range(argc)))+'; '
    a+=f'push dword ptr [ebp-8]; popfd; call dword ptr [ebx+{iat}]; pushfd; pushad; mov edx,{ident}; call {log}; popad; popfd; lea esp,[esp+4]; pop ebx; pop ebp; ret {argc*4}'
    first=next(i for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(assemble(a,rva),rva) if i.mnemonic=='call')
    return a.replace('0x12345678',str(first.address+first.size))

def build():
    OUT.mkdir(parents=True,exist_ok=True);assert not (OUT/'manifest.json').exists();raw=SOURCE.read_bytes();assert hashlib.sha256(raw).hexdigest()=='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'
    p=pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;align=lambda x,a:(x+a-1)//a*a
    rva=align(p.OPTIONAL_HEADER.SizeOfImage,4096);data=rva+0x4000;log=rva+0x1000;raw_at=align(len(raw),p.OPTIONAL_HEADER.FileAlignment)
    imports={i.name.decode():i.address-base for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name};imports['WinVerifyTrust']=0x10f00
    bodies=[];sites=[];md=Cs(CS_ARCH_X86,CS_MODE_32);decoded={}
    executable=lambda at:any(s.VirtualAddress<=at<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000 for s in p.sections)
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if not e.forwarder}
    # Address-taken code roots are conservatively included and recorded, not
    # mistaken for proven dynamic reachability. No raw byte-match edits.
    address_roots=set()
    for block in p.DIRECTORY_ENTRY_BASERELOC:
        for e in block.entries:
            if e.type!=3:continue
            target=struct.unpack('<I',p.get_data(e.rva,4))[0]-base
            if executable(target):address_roots.add(target)
    pending=list(roots|address_roots)
    while pending:
        at=pending.pop()
        while at not in decoded and executable(at):
            i=next(md.disasm(p.get_data(at,15),at,count=1),None)
            if i is None:break
            decoded[at]=i;following=at+i.size
            if i.mnemonic.startswith('j') or i.mnemonic=='call':
                if i.op_str.startswith('0x'):
                    target=int(i.op_str,16)
                    if executable(target):pending.append(target)
                if i.mnemonic=='jmp':break
            if i.mnemonic.startswith(('ret','iret')) or i.mnemonic in ['int3','ud2']:break
            at=following
    relocset={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
    for name,(ident,argc) in APIS.items():
        wr=rva+(ident-1)*0x100;asm=wrapper(wr,imports[name],ident,argc,log);code=assemble(asm,wr);assert len(code)<0x100
        bodies.append((wr,code));(OUT/(name+'.asm')).write_text(asm)
        pattern=b'\xff\x15'+struct.pack('<I',base+imports[name]);matches=[]
        for at,i in decoded.items():
            if bytes(i.bytes)==pattern and at+2 in relocset:matches.append(at)
        matches.sort()
        if name=='WinVerifyTrust':assert {0x9713,0x9783}<=set(matches),matches
        assert matches,(name,'No decoded relocated native call')
        sites.extend(dict(api=name,id=ident,argc=argc,rva=at,wrapper=wr,original=pattern.hex()) for at in matches)
    lasm=logger(data);lcode=assemble(lasm,log);assert len(lcode)<0x1000;bodies.append((log,lcode));(OUT/'logger.asm').write_text(lasm)
    for at,code in bodies:
        ins=list(md.disasm(code,at));assert sum(i.size for i in ins)==len(code)
        assert not any(i.mnemonic.startswith(('bswap','cmpxchg','xadd','cmov')) for i in ins)
    removed={s['rva']+2 for s in sites};reloc=bytearray()
    for block in p.DIRECTORY_ENTRY_BASERELOC:
        vals=[e.type<<12|e.rva-block.struct.VirtualAddress for e in block.entries if e.type and e.rva not in removed]
        if not vals:continue
        if len(vals)%2:vals.append(0)
        reloc+=struct.pack('<II',block.struct.VirtualAddress,8+2*len(vals))+struct.pack('<'+'H'*len(vals),*vals)
    assert len(reloc)<0x2000
    output=bytearray(raw.ljust(raw_at,b'\0')+bytes(0x45000));output[raw_at+0x4000:raw_at+0x4010]=MAGIC
    for at,code in bodies:output[raw_at+at-rva:raw_at+at-rva+len(code)]=code
    output[raw_at+0x2000:raw_at+0x2000+len(reloc)]=reloc
    header=p.sections[-1].get_file_offset()+40;assert header+80<=p.OPTIONAL_HEADER.SizeOfHeaders and raw[header:header+80]==bytes(80)
    for n,(name,size,va,fo,flags) in enumerate([(b'.59trace',0x4000,rva,raw_at,0x60000020),(b'.59log',0x41000,data,raw_at+0x4000,0xc0000040)]):
        output[header+n*40:header+(n+1)*40]=struct.pack('<8s6I2HI',name,size,va,size,fo,0,0,0,0,flags)
    def set32(s,key,value):struct.pack_into('<I',output,s.get_field_absolute_offset(key),value)
    struct.pack_into('<H',output,p.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(p.sections)+2)
    set32(p.OPTIONAL_HEADER,'SizeOfImage',data+0x41000);set32(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+0x4000);set32(p.OPTIONAL_HEADER,'SizeOfInitializedData',p.OPTIONAL_HEADER.SizeOfInitializedData+0x41000)
    for idx,va,size in [(5,rva+0x2000,len(reloc)),(4,0,0)]:set32(p.OPTIONAL_HEADER.DATA_DIRECTORY[idx],'VirtualAddress',va);set32(p.OPTIONAL_HEADER.DATA_DIRECTORY[idx],'Size',size)
    for s in sites:
        at=p.get_offset_from_rva(s['rva']);output[at:at+6]=b'\xe8'+struct.pack('<i',s['wrapper']-s['rva']-5)+b'\x90'
    checksum=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',output,checksum,0);q=pefile.PE(data=bytes(output));struct.pack_into('<I',output,checksum,q.generate_checksum())
    (OUT/'sfc.dll').write_bytes(output)
    manifest=dict(source=str(SOURCE),source_SHA256=hashlib.sha256(raw).hexdigest(),output_SHA256=hashlib.sha256(output).hexdigest(),image_base=base,code_RVA=rva,log_RVA=data,logger_RVA=log,sites=sites,imports=imports,record_size=512,record_capacity=512,CFG_roots=sorted(roots),address_taken_roots=sorted(address_roots),policy_changed=False,native_call_once=True,guest_tested=False,scope='Private probe only. Logs successful NTOSKRNL named operations, writes through tracked handles, and NTOSKRNL trust decisions. Native failures without a known handle are not attributed. Instrumentation adds memory accesses and is not a production equivalence certificate.')
    (OUT/'manifest.json').write_text(json.dumps(manifest,indent=2));print('BUILT',len(sites),'private call wrappers',manifest['output_SHA256'])

if __name__=='__main__':build()
