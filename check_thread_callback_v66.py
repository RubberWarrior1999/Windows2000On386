"""New regression after native baseline join failure: compiled callback ABI."""
import struct
from v66_common import *
import arithmetic100_v66 as A
from build_native_time_v66 import symbol

def main(folder=None):
    target=Path(folder) if folder else O/'Windows/native-Time';exe=target/'RTL66.EXE';raw=exe.read_bytes();pe=A.D.pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase;symbols={n:base+symbol(pe,raw,n) for n in ['_thread_test@4','_function','_expected']};source=A.D.pefile.PE(str(A.SOURCE));targetbase=source.OPTIONAL_HEADER.ImageBase;api=targetbase+next(e.address for e in source.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlTimeToTimeFields');vectors=read(O/'arithmetic/100-public-API-differential.json')['normal'];uc=dependency('unicorn');from unicorn import x86_const as X
    rows=[]
    for variant in (0,1):
        for identity in range(4):
            em=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);em.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+4095)//4096*4096);em.mem_write(base,pe.get_memory_mapped_image());image=bytearray(source.get_memory_mapped_image())
            if variant:image[A.RVA:A.RVA+24]=A.NEW
            em.mem_map(targetbase,(len(image)+4095)//4096*4096);em.mem_write(targetbase,bytes(image));em.mem_write(symbols['_function'],struct.pack('<I',api));em.mem_write(symbols['_expected'],b''.join(struct.pack('<8h',*r['fields']) for r in vectors));em.mem_map(0x41000000,0x10000);em.mem_map(0x45000000,4096);em.mem_map(0x49000000,4096);stack=0x41008000;stop=0x49000000;em.mem_write(stack,struct.pack('<II',stop,0x45000000));em.mem_write(0x45000000,struct.pack('<II',identity,0));em.reg_write(X.UC_X86_REG_ESP,stack);em.reg_write(X.UC_X86_REG_EFLAGS,0x202)
            preserved={getattr(X,'UC_X86_REG_'+n):0x12340000+i for i,n in enumerate(['EBX','EBP','ESI','EDI'])}
            for reg,value in preserved.items():em.reg_write(reg,value)
            calls=[0]
            def count(*args):calls[0]+=1
            em.hook_add(uc.UC_HOOK_CODE,count,begin=api,end=api);em.emu_start(symbols['_thread_test@4'],stop,count=1000000);failures=struct.unpack('<II',em.mem_read(0x45000000,8))[1]
            assert em.reg_read(X.UC_X86_REG_EIP)==stop and em.reg_read(X.UC_X86_REG_ESP)==stack+8 and calls[0]==512 and failures==0
            if folder:assert struct.unpack('<I',em.mem_read(0x45000008,4))[0]==512
            assert all(em.reg_read(reg)==value for reg,value in preserved.items());rows.append(dict(variant=variant,thread_identity=identity,API_calls=calls[0],value_failures=failures,stdcall_ABI_preserved=True))
    save(target.relative_to(O)/'compiled-thread-regression.json',dict(exe_SHA256=sha(exe),source_image_SHA256=A.SOURCE_SHA,symbols={n:hex(v-base) for n,v in symbols.items()},rows=rows,total_calls=sum(r['API_calls'] for r in rows),scope='Unicorn execution of actual compiled callback with complete source API; isolates callback/ABI arithmetic from Windows thread creation, loader callbacks and wait signaling. Does not close native concurrency failure.'))
    print('Compiled thread callback regression PASS',len(rows),'cases',sum(r['API_calls'] for r in rows),'API calls',flush=True)

if __name__=='__main__':main()
