"""Version-local exported implementation tests; no driver changes in foreign projects."""
import hashlib,json,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from proof_cache_v57x import O

def main():
    pe=dependency('pefile');u=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*']);audit=json.loads((O/'foreign-GDI-import-audit.json').read_text());rows=[];absent=[]
    for entry in audit['WIN32K_exports']:
        if not entry['export_present']:absent.append(dict(sha256=entry['sha256'],projects=entry['projects'],alternative='Do not import this absent API. Preserve the existing original route/independent CPU policy. No equivalent public NT4 query has been certified by this audit.'));continue
        raw=Path(entry['path']).read_bytes();assert hashlib.sha256(raw).hexdigest()==entry['sha256'];p=pe.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase
        slots=[i.address for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name==b'ZwQuerySystemInformation'];assert slots
        results=[]
        for cap,count,status in [(2,1,0),(2,2,0),(2,0,0),(2,255,0),(2,1,0xc0000001),(0,1,0)]:
            vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);image=p.get_memory_mapped_image();vm.mem_map(base,(len(image)+4095)&~4095);vm.mem_write(base,image)
            vm.mem_map(0x200000,0x4000);vm.mem_map(0x30000000,4096);vm.mem_write(0x30000000,bytes.fromhex('c21000'));vm.mem_map(0x70000000,4096)
            for slot in slots:vm.mem_write(slot,struct.pack('<I',0x30000000))
            stack=0x203000;output=0x200100;vm.mem_write(stack,struct.pack('<III',0x70000000,cap,output));vm.mem_write(output,struct.pack('<I',0xc0dec0de));vm.reg_write(x.UC_X86_REG_ESP,stack);calls=[]
            def syscall(uc,address,size,data):
                if address!=0x30000000:return
                sp=uc.reg_read(x.UC_X86_REG_ESP);_,kind,buffer,length,returned=struct.unpack('<5I',uc.mem_read(sp,20));assert kind==0 and length==44 and returned==0
                info=bytearray(44);info[40]=count;uc.mem_write(buffer,bytes(info));uc.reg_write(x.UC_X86_REG_EAX,status);calls.append(1)
            vm.hook_add(u.UC_HOOK_CODE,syscall);vm.emu_start(base+entry['RVA'],0x70000000,count=10000)
            success=cap==2 and status<0x80000000;expected=((count if count<128 else count-256)&0xffffffff) if success else 0xc0dec0de
            got=int.from_bytes(vm.mem_read(output,4),'little');assert vm.reg_read(x.UC_X86_REG_EAX)==int(success) and got==expected and vm.reg_read(x.UC_X86_REG_ESP)==stack+12
            assert len(calls)==(1 if cap==2 else 0)
            results.append(dict(capability=cap,count=count,NTSTATUS=hex(status),BOOL=int(success),output=hex(got),stdcall_ret8=True))
        rows.append(dict(path=entry['path'],sha256=entry['sha256'],projects=entry['projects'],RVA=entry['RVA'],ordinal=entry['ordinal'],tests=results))
    report=dict(status='PASS_VERSION_LOCAL_EXPORTED_QUERY_TESTS',exported_images_tested=len(rows),cases=sum(len(r['tests']) for r in rows),implementations=rows,absent_images=absent,
      exact_API_code_executed=True,ZwQuerySystemInformation_stubbed=True,foreign_initialization_or_graphics_certified=False,foreign_drivers_modified=False,
      conclusion='XP and Server2003 candidates may use only their version-local verified WIN32K export after an independent initialization test. NT4 must retain its existing policy; no absent import or loader bypass introduced.')
    (O/'foreign-EngQuery-tests.json').write_text(json.dumps(report,indent=2));print('FOREIGN ENGQUERY TESTS PASS',len(rows),'images;',report['cases'],'cases;',len(absent),'API absent',flush=True)

if __name__=='__main__':main()
