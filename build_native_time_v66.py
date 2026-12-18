"""Compile the source-bound API fixture, then verify its exact capture ABI."""
import subprocess,struct,shutil
from v66_common import *
import arithmetic100_v66 as A

FOLDER=O/'Windows/native-Time'
SOURCE_C=R/'native_time_probe_v66.c'

def symbol(pe,raw,name):
    at=pe.FILE_HEADER.PointerToSymbolTable;n=pe.FILE_HEADER.NumberOfSymbols;strings=at+18*n;index=0
    while index<n:
        record=raw[at+18*index:at+18*(index+1)];key=record[:8]
        if key[:4]==bytes(4):start=strings+int.from_bytes(key[4:8],'little');key=raw[start:raw.index(b'\0',start)]
        else:key=key.rstrip(b'\0')
        if key.decode(errors='replace')==name:return pe.sections[struct.unpack_from('<h',record,12)[0]-1].VirtualAddress+int.from_bytes(record[8:12],'little')
        index+=1+record[17]
    raise ValueError('Missing exact ABI symbol '+name)

def build():
    storage(extra=4<<20);FOLDER.mkdir(parents=True,exist_ok=True)
    if (FOLDER/'RTL66.EXE').exists():
        prior=FOLDER/'revisions'/sha(FOLDER/'RTL66.EXE')
        if not prior.exists():
            prior.mkdir(parents=True)
            for name in ['RTL66.EXE','source.c','native_time_vectors_v66.h','build.json','compiled-ABI.json','compiler.txt']:
                if (FOLDER/name).exists():shutil.copyfile(FOLDER/name,prior/name)
    assert sha(A.SOURCE)==A.SOURCE_SHA;pe=A.D.pefile.PE(str(A.SOURCE));assert pe.OPTIONAL_HEADER.AddressOfEntryPoint==0 and not getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) and pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size==0
    text=pe.get_section_by_rva(A.RVA);vectors=read(O/'arithmetic/100-public-API-differential.json')['normal'];oracle=next(i for i,row in enumerate(vectors) if row['Gregorian_oracle_checked'] and row['fields'][:3]==[2000,2,28]);api=next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlTimeToTimeFields')
    old_starts=[i.address for i in A.decoded(A.OLD)[1]];new_starts=[i.address for i in A.decoded(A.NEW)[1]]
    header='#ifndef NATIVE_TIME_VECTORS_V66\n#define NATIVE_TIME_VECTORS_V66\n'
    for name,value in dict(SOURCE_IMAGE_BASE=pe.OPTIONAL_HEADER.ImageBase,SOURCE_IMAGE_SIZE=pe.OPTIONAL_HEADER.SizeOfImage,API_RVA=api,WINDOW_RVA=A.RVA,WINDOW_BYTES=len(A.OLD),TEXT_RVA=text.VirtualAddress,TEXT_FILE_OFFSET=text.PointerToRawData,TEXT_BYTES=min(text.Misc_VirtualSize,text.SizeOfRawData),VECTOR_COUNT=len(vectors),ORACLE_INDEX=oracle,OLD_STARTS_COUNT=len(old_starts),NEW_STARTS_COUNT=len(new_starts)).items():header+=f'#define {name} {value}UL\n'
    header+='static const BYTE old_bytes[]={'+','.join(map(str,A.OLD))+'};\nstatic const BYTE new_bytes[]={'+','.join(map(str,A.NEW))+'};\n'
    header+='static const DWORD old_starts[]={'+','.join(map(str,old_starts))+'};\nstatic const DWORD new_starts[]={'+','.join(map(str,new_starts))+'};\n'
    header+='typedef struct {DWORD lo,hi,oracle;SHORT fields[8];} VECTOR;\nstatic const VECTOR vectors[]={\n'
    for row in vectors:
        ticks=int(row['ticks'],16);header+='{'+f'{ticks&0xffffffff}UL,{ticks>>32}UL,{int(row["Gregorian_oracle_checked"])}UL,'+'{'+','.join(map(str,row['fields']))+'}},\n'
    header+='};\n#endif\n';(FOLDER/'native_time_vectors_v66.h').write_text(header);source=SOURCE_C;(FOLDER/'source.c').write_bytes(source.read_bytes());compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';exe=FOLDER/'RTL66.EXE'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--major-subsystem-version,4','-Wl,--minor-subsystem-version,0','-Wl,--entry,_start@0','-I',str(FOLDER),'-o',str(exe),str(source),'-lkernel32'];p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);(FOLDER/'compiler.txt').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr
    q=A.D.pefile.PE(str(exe));save(FOLDER.relative_to(O)/'build.json',dict(source_image=str(A.SOURCE),source_image_SHA256=A.SOURCE_SHA,source_C_SHA256=sha(source),executable=str(exe),executable_SHA256=sha(exe),generated_header_SHA256=sha(FOLDER/'native_time_vectors_v66.h'),window_RVA=A.RVA,old=A.OLD.hex(),new=A.NEW.hex(),normal_vectors=len(vectors),Gregorian_oracle_vectors=sum(r['Gregorian_oracle_checked'] for r in vectors),imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in q.DIRECTORY_ENTRY_IMPORT},source_entrypoint=0,source_imports=0,source_TLS_callbacks=False,private_alias='WINNT.1/TEMP/NT66.DLL',patch_on_disk=False,optimization_scope='One private loaded alias code window, restored before unload; system NTDLL untouched',production_promoted=False))
    print('Native API fixture compiled',exe.stat().st_size,flush=True)

def abi():
    uc=dependency('unicorn');from unicorn import x86_const as X
    exe=FOLDER/'RTL66.EXE';raw=exe.read_bytes();pe=A.D.pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase;entry=base+symbol(pe,raw,'_calltime@16');source=A.D.pefile.PE(str(A.SOURCE));targetbase=source.OPTIONAL_HEADER.ImageBase;target=targetbase+next(e.address for e in source.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlTimeToTimeFields');original=source.get_memory_mapped_image();fast=bytearray(original);fast[A.RVA:A.RVA+24]=A.NEW;rows=[]
    for ticks in (0,125962560000000000,132223104000000000,2**64-1):
        endpoints=[]
        for image in (original,fast):
            em=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);em.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+4095)//4096*4096);em.mem_write(base,pe.get_memory_mapped_image());em.mem_map(targetbase,(len(image)+4095)//4096*4096);em.mem_write(targetbase,bytes(image));em.mem_map(0x41000000,0x4000);em.mem_map(0x45000000,0x4000);em.mem_map(0x49000000,4096);stack=0x41002000;input=0x45000010;output=0x45001000;capture=0x45002000;stop=0x49000000;em.mem_write(input,struct.pack('<Q',ticks));em.mem_write(stack,struct.pack('<5I',stop,target,input,output,capture));ids=[getattr(X,'UC_X86_REG_'+r) for r in ['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']];initial=[0x11111111*(i+1)&0xffffffff for i in range(8)];initial[4]=stack
            for r,v in zip(ids,initial):em.reg_write(r,v)
            em.reg_write(X.UC_X86_REG_EFLAGS,0x202);em.emu_start(entry,stop,count=30000);state=[em.reg_read(r) for r in ids];expected=list(initial);expected[4]=stack+20;assert state==expected and em.reg_read(X.UC_X86_REG_EFLAGS)==0x202
            captured=struct.unpack('<9I',em.mem_read(capture,36));assert captured[3]==stack-40;endpoints.append(dict(captured=captured,fields=bytes(em.mem_read(output,16)).hex(),caller_restored=True,caller_ESP=state[4]))
        assert endpoints[0]==endpoints[1];rows.append(dict(ticks=hex(ticks),endpoint=endpoints[0]))
    save(FOLDER.relative_to(O)/'compiled-ABI.json',dict(executable_SHA256=sha(exe),symbol_RVA=entry-base,rows=rows,complete_caller_GPR_flags_and_stack_restored=True,scope='Compiled naked capture wrapper with complete source API in Unicorn, independently checked before Windows; no Windows qualification inferred'))
    print('Compiled native capture ABI PASS',len(rows)*2,'calls',flush=True)

if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('action',choices=['build','abi']);a=p.parse_args();globals()[a.action]()
