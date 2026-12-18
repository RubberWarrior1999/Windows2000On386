"""Run the exact kernel import-policy instructions, including its _strnicmp."""
import hashlib,json,struct
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import O

def main():
    path=O/'kernel-source.exe';raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
    p=dependency('pefile').PE(data=raw);c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32)
    assert digest=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    base=p.OPTIONAL_HEADER.ImageBase;assert base==0x400000
    assert next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'_strnicmp')==0x5ffa0
    assert p.get_data(0xcec53,6).hex()=='0f858f040000' and p.get_data(0xcf0f8,5).hex()=='b87a0000c0'
    # Follow the actual image entry, including appended startup code which the
    # historical pre-.386 index intentionally omits. Add the bounded service
    # table only after its assignment to the exported descriptor is reached.
    image=p.get_memory_mapped_image();graph={};parents={};owners={};bad=set()
    executable=[(s.VirtualAddress,s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in p.sections if s.Characteristics&0x20000000]
    todo=[(p.OPTIONAL_HEADER.AddressOfEntryPoint,None)];phase=0
    while todo or phase==0:
        if not todo:
            assert {0x1535ee,0x153617,0x153626}<=set(graph)
            assert p.get_data(0x1535ee,10).hex()=='c7052009480028224700'
            assert p.get_data(0x153617,5).hex()=='a108264700' and p.get_data(0x153626,5).hex()=='a328094800'
            descriptor=next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeServiceDescriptorTable')
            assert descriptor==0x80920 and p.get_data(descriptor,16)==bytes(16)
            count=int.from_bytes(p.get_data(0x72608,4),'little');assert count==248
            table_roots=[int.from_bytes(p.get_data(0x72228+4*n,4),'little')-base for n in range(count)]
            relocation_rvas={e.rva for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3}
            assert all(0x72228+4*n in relocation_rvas for n in range(count))
            todo.extend((r,'SSDT') for r in table_roots);phase=1
        at,parent=todo.pop()
        if at in graph or not any(lo<=at<hi for lo,hi in executable):continue
        ins=next(md.disasm(image[at:at+15],at),None)
        if ins is None:continue
        graph[at]=ins;parents[at]=parent;assert len(graph)<1200000
        for byte in range(at,at+ins.size):
            if byte in owners and owners[byte]!=at:bad.update([at,owners[byte]])
            owners[byte]=at
        op=ins.mnemonic;args=ins.op_str
        if op in ['ret','retf','iret','iretd','int3','ud2','hlt']:continue
        if op.startswith(('j','loop','call')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']):
            todo.append((int(args,16),at))
            if op=='jmp':continue
        elif op=='jmp':continue
        todo.append((at+ins.size,at))
    checks=[0xcebd4,0xcebe4,0xcebf7,0xcec4a,0xcec53,0xcf0e8,0xcf0f8]
    assert all(a in graph and a not in bad for a in checks),[(hex(a),a in graph,a in bad) for a in checks]
    u=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*']);rows=[]
    for names,expected in [(['WIN32K.SYS'],False),(['WIN32K.SYS','ntoskrnl.exe'],True),(['ntoskrnl.exe','WIN32K.SYS'],True),(['WIN32K.SYS','dxapi.sys'],False),(['ntoskrnl.exe'],False)]:
        vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);image=p.get_memory_mapped_image();vm.mem_map(base,(len(image)+4095)&~4095);vm.mem_write(base,image)
        vm.mem_map(0x200000,4096);vm.mem_map(0x300000,4096);frame=0x300800
        vm.mem_write(frame+8,struct.pack('<I',0x200000));rejected=False;steps=[]
        for name in names:
            vm.mem_write(0x200100,name.encode()+b'\0');vm.reg_write(x.UC_X86_REG_EBP,frame);vm.reg_write(x.UC_X86_REG_ESP,0x300400);vm.reg_write(x.UC_X86_REG_EAX,0x100)
            reached=[]
            def stop(uc,address,size,data):
                if address in [base+0xcec59,base+0xcf0e8]:reached.append(address-base);uc.emu_stop()
            hook=vm.hook_add(u.UC_HOOK_CODE,stop);vm.emu_start(base+0xcebd4,base+len(image),count=20000);vm.hook_del(hook)
            assert len(reached)==1,reached
            rejected=reached[0]==0xcf0e8;steps.append(dict(import_name=name,reached=hex(reached[0]),GdiLink=int.from_bytes(vm.mem_read(frame-0x14,4),'little'),NormalLink=int.from_bytes(vm.mem_read(frame-0x1c,4),'little')))
            if rejected:break
        assert rejected==expected,(names,steps)
        status=None
        if rejected:
            vm.emu_start(base+0xcf0f8,base+0xcf0fd,count=1);status=hex(vm.reg_read(x.UC_X86_REG_EAX));assert status=='0xc000007a'
        rows.append(dict(imports=names,rejected=rejected,NTSTATUS_on_rejection=status,steps=steps))
    report=dict(status='PASS_EXACT_BINARY_POLICY',source=str(path),source_sha256=digest,rooted_instructions=checks,
      original_code_executed=True,strnicmp_stubbed=False,memory_environment='isolated mapped image and fresh locals for the import-classification slice',
      scope='Classification and exact failure status only; not an emulation of the full Windows loader or runtime NTSTATUS trace',
      entry_authority=dict(image_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint,service_table=0x72228,service_count=248,descriptor=descriptor,initializers=[0x1535ee,0x153617,0x153626]),
      tests=rows,disassembly=[dict(RVA=i.address,hex=bytes(i.bytes).hex(),assembly=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(0xcebd4,0x85),0xcebd4)],
      upstream_context='https://raw.githubusercontent.com/reactos/reactos/master/ntoskrnl/mm/ARM3/sysldr.c')
    (O/'GDI-import-policy-proof.json').write_text(json.dumps(report,indent=2));print('EXACT GDI POLICY PASS',len(rows),flush=True)

if __name__=='__main__':main()
