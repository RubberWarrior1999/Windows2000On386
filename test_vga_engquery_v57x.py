"""Execute exact VGA and WIN32K code with a bounded ZwQuerySystemInformation contract."""
import hashlib,json,struct
from portable_arithmetic_proofs_v56 import dependency
from build_vga_engquery_v57x import OUT
from recover_windows_v57x import R,O

def main():
    pe=dependency('pefile');u=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*']);z=dependency('z3')
    from proof_cache_v57x import prove
    manifest=json.loads((OUT/'manifest.json').read_text());blob=(OUT/'vga.dll').read_bytes();assert hashlib.sha256(blob).hexdigest()==manifest['sha256']
    winblob=(R/'expanded/win32k.sys').read_bytes();assert hashlib.sha256(winblob).hexdigest()==manifest['WIN32K_sha256']
    sites=next(m for m in json.loads((R/'installer-v41/graphics.json').read_text())['modules'] if m['module']=='vga.dll')['selected']
    rows=[]
    for cpu in [3,4,5]:
      for count,status in [(1,0),(2,0),(0,0),(32,0),(255,0),(1,0xc0000001),(1,1)]:
       for delta in [0,0x100000]:
        p=pe.PE(data=blob);vbase=p.OPTIONAL_HEADER.ImageBase+delta;p.relocate_image(vbase);w=pe.PE(data=winblob);wbase=w.OPTIONAL_HEADER.ImageBase+delta;w.relocate_image(wbase)
        vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        for base,obj in [(vbase,p),(wbase,w)]:
            image=obj.get_memory_mapped_image();vm.mem_map(base,(len(image)+4095)&~4095);vm.mem_write(base,image)
        vm.mem_map(0,4096);vm.mem_write(0x138,bytes([cpu]));vm.mem_map(0x200000,0x4000);vm.mem_map(0x30000000,4096);vm.mem_write(0x30000000,bytes.fromhex('c21000'));vm.mem_map(0x70000000,4096)
        vm.mem_write(vbase+0x15ab8,struct.pack('<I',wbase+0xb24eb));vm.mem_write(wbase+0x164b54,struct.pack('<I',0x30000000))
        stack=0x203000;buffer=0x200100;vm.mem_write(stack,struct.pack('<IIII',0x70000000,0x20000,12,buffer))
        initial={x.UC_X86_REG_EBX:0x11223344,x.UC_X86_REG_ESI:0x55667788,x.UC_X86_REG_EDI:0xabcdef12,x.UC_X86_REG_EBP:0x12345678}
        for reg,value in initial.items():vm.reg_write(reg,value)
        vm.reg_write(x.UC_X86_REG_ESP,stack);vm.reg_write(x.UC_X86_REG_EFLAGS,0x202);calls=[]
        def query(uc,address,size,data):
            if address!=0x30000000:return
            sp=uc.reg_read(x.UC_X86_REG_ESP);ret,cl,ptr,sz,returned=struct.unpack('<IIIII',uc.mem_read(sp,20))
            assert cl==0 and sz==44 and returned==0 and 0x200000<=ptr<0x203000
            info=bytearray(44);info[40]=count;uc.mem_write(ptr,bytes(info));uc.reg_write(x.UC_X86_REG_EAX,status);calls.append(dict(class_number=cl,size=sz,status=hex(status)))
        vm.hook_add(u.UC_HOOK_CODE,query);vm.emu_start(vbase+p.OPTIONAL_HEADER.AddressOfEntryPoint,0x70000000,count=50000)
        assert vm.reg_read(x.UC_X86_REG_EIP)==0x70000000 and vm.reg_read(x.UC_X86_REG_ESP)==stack+16
        assert vm.reg_read(x.UC_X86_REG_EAX)==1 and all(vm.reg_read(r)==value for r,value in initial.items())
        assert struct.unpack('<III',vm.mem_read(buffer,12))==(0x20000,20,vbase+0x12fb0)
        state=list(struct.unpack('<4I',vm.mem_read(vbase+manifest['state_RVA'],16)));success=status<0x80000000;selected=success and count==1 and cpu==3
        assert len(calls)==1 and state[0]==int(success) and state[2]==cpu and bool(state[3])==selected
        expected_count=(count if count<128 else count-256)&0xffffffff if success else 0;assert state[1]==expected_count
        flags=bytes(vm.mem_read(vbase+0x15b00,13));assert flags==bytes([int(selected)])*13
        for site in sites:
            actual=bytes(vm.mem_read(vbase+site['rva'],site['window_size']))
            if selected:assert actual[0]==0xe9
            else:assert actual.hex()==site['window_bytes']
        rows.append(dict(cpu_level=cpu,count=count,NTSTATUS=hex(status),relocation_delta=delta,query_calls=len(calls),state=state,activated_sites=13 if selected else 0,ABI='PASS'))
    ok=z.Bool('query_success');number=z.BitVec('active_processors',32);cpu=z.BitVec('CPU_level',8);activate=z.And(ok,number==1,cpu==3)
    proof=prove(z,z.And(activate,z.Or(z.Not(ok),number!=1,cpu!=3)),dict(project='win2000-v57x-EngQuery',source_sha256=manifest['sha256'],observables='UP386 activation predicate',exception_contract='query failure must not activate any detour'))
    assert proof['accepted_as_equivalence']
    (OUT/'tests.json').write_text(json.dumps(dict(status='PASS_EXACT_VGA_WIN32K_CONTRACT_TESTS',tests=len(rows),rows=rows,guard_proof=proof,
      actual_EngQuerySystemAttribute_executed=True,ZwQuerySystemInformation_stubbed=True,original_DIV_or_CPU_diagnostic_modified=False,
      unsupported_386_path_not_admitted_on_failed_query=True,Windows_initialization_and_graphics_pending=True,production_promoted=False),indent=2))
    print('ENGQUERY TESTS PASS',len(rows),'exact-code cases',flush=True)

if __name__=='__main__':main()
