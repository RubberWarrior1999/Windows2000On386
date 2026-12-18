"""Source-specific entry/relocation tests and conservative template veto evidence."""
import hashlib,json,struct
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import R,O

def main():
    pe=dependency('pefile');cs=dependency('capstone');uc=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*'])
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    original=(R/'expanded/vga.dll').read_bytes();modified=(O/'native-graphics/vga.dll.before').read_bytes()
    a=pe.PE(data=original);b=pe.PE(data=modified);base=a.OPTIONAL_HEADER.ImageBase
    assert a.get_data(0x46a6,7).hex()=='c74108b02ff85f' and a.get_data(0x46ad,7).hex()=='c7410414000000'
    assert b.get_data(0x15eb9,7).hex()=='619de9d2e7feff'
    rel=lambda p:{e.rva for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3}
    assert rel(a)<=rel(b)
    ddi=[]
    for n in range(20):
        index,va=struct.unpack('<II',a.get_data(0x12fb0+8*n,8));rva=va-base
        assert 0x12fb0+8*n+4 in rel(a) and any(s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000 for s in a.sections)
        ddi.append(dict(index=index,RVA=rva))
    todo=[a.OPTIONAL_HEADER.AddressOfEntryPoint]+[r['RVA'] for r in ddi];graph={};indirect=[];image=a.get_memory_mapped_image();resolved=False
    selector_producers={0x8433:'ba3885f75f',0x843f:'baf484f75f',0x8444:'8955a4',0x84ee:'ff65a4'}
    while todo or not resolved:
        if not todo:
            assert all(at in graph and bytes(graph[at].bytes).hex()==blob for at,blob in selector_producers.items())
            # Real rooted code materializes these addresses, stores them in a
            # local and consumes that local as a JMP target. This establishes
            # code evidence, not closure of all possible aliases/callbacks.
            todo.extend([0x8538,0x84f4]);resolved=True
        at=todo.pop()
        if at in graph or not any(s.VirtualAddress<=at<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000 for s in a.sections):continue
        i=next(md.disasm(image[at:at+15],at),None)
        if i is None:continue
        graph[at]=i;assert len(graph)<100000
        if i.mnemonic in ['ret','retf','iret','iretd','int3','hlt','ud2']:continue
        if i.mnemonic.startswith(('j','loop','call')):
            if i.operands and i.operands[0].type==cs.x86.X86_OP_IMM:todo.append(i.operands[0].imm)
            else:indirect.append(dict(RVA=at,assembly=i.mnemonic+' '+i.op_str))
            if i.mnemonic=='jmp':continue
        todo.append(at+i.size)
    bswaps=[dict(RVA=at,hex=bytes(i.bytes).hex()) for at,i in graph.items() if i.mnemonic=='bswap']
    manifest_path=R/'installer-v41/graphics.json';manifest=next(m for m in json.loads(manifest_path.read_text())['modules'] if m['module']=='vga.dll')
    assert manifest['sha256']==hashlib.sha256(modified).hexdigest() and manifest['bswap_total']==13
    catalog_sites=[]
    for site in manifest['selected']:
        assert a.get_data(site['rva'],site['window_size']).hex()==site['window_bytes']
        catalog_sites.append(dict(RVA=site['rva'],size=site['window_size'],bytes=site['window_bytes'],rooted_from_DDI=site['rva'] in graph,
          optimized_instruction_rvas=site['optimized_instruction_rvas']))
    pointers=[]
    for r in rel(a):
        target=int.from_bytes(a.get_data(r,4),'little')-base
        near=[s['RVA'] for s in catalog_sites if s['RVA']-64<=target<s['RVA']+s['size']+16]
        if near:pointers.append(dict(relocation_RVA=r,target_RVA=target,near_bswap=near,
          classification='ROOTED_LOCAL_INDIRECT_JUMP_SELECTOR' if r in [0x8434,0x8440] else 'UNCLASSIFIED',
          local_store_RVA=0x8444 if r in [0x8434,0x8440] else None,consumer_RVA=0x84ee if r in [0x8434,0x8440] else None))
    copies=[dict(RVA=at,assembly=i.mnemonic+' '+i.op_str) for at,i in graph.items() if 'movs' in i.mnemonic or 'stos' in i.mnemonic]
    trials=[]
    for load_base in [base,0x51000000,0x60000000]:
        outcomes=[]
        for name,blob in [('original',original),('modified-native-selector',modified)]:
            p=pe.PE(data=blob);p.relocate_image(load_base);mapped=p.get_memory_mapped_image()
            vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);vm.mem_map(load_base,(len(mapped)+4095)&~4095);vm.mem_write(load_base,mapped)
            vm.mem_map(0,4096);vm.mem_write(0x138,b'\x05') # native CPU selector; no mock NTOS import resolution
            vm.mem_map(0x200000,0x2000);vm.mem_map(0x70000000,4096);stack=0x201000;buffer=0x200100
            vm.mem_write(stack,struct.pack('<IIII',0x70000000,0x20000,12,buffer));vm.mem_write(buffer,bytes([0xa5])*16)
            initial={reg:(0x11223344+n*0x01010101)&0xffffffff for n,reg in enumerate([x.UC_X86_REG_EAX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,x.UC_X86_REG_EBX,x.UC_X86_REG_EBP,x.UC_X86_REG_ESI,x.UC_X86_REG_EDI])}
            for reg,value in initial.items():vm.reg_write(reg,value)
            vm.reg_write(x.UC_X86_REG_ESP,stack);vm.reg_write(x.UC_X86_REG_EFLAGS,0x202)
            vm.emu_start(load_base+p.OPTIONAL_HEADER.AddressOfEntryPoint,0x70000000,count=10000)
            assert vm.reg_read(x.UC_X86_REG_EIP)==0x70000000
            result=dict(name=name,regs={str(r):vm.reg_read(r) for r in initial},ESP=vm.reg_read(x.UC_X86_REG_ESP),flags=vm.reg_read(x.UC_X86_REG_EFLAGS),driver_enable_data=bytes(vm.mem_read(buffer,16)).hex())
            assert result['ESP']==stack+16 and vm.reg_read(x.UC_X86_REG_EAX)==1
            assert struct.unpack('<III',vm.mem_read(buffer,12))==(0x20000,20,load_base+0x12fb0)
            outcomes.append(result)
        assert {k:v for k,v in outcomes[0].items() if k!='name'}=={k:v for k,v in outcomes[1].items() if k!='name'}
        trials.append(dict(load_base=hex(load_base),result='PASS_NATIVE_ENTRY_ABI_AND_RELOCATION',outcomes=outcomes))
    lesson_root=R.parent/'386-direct-kernel-lab/r10b-sign-hybrid-audit'
    lessons=[dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in [lesson_root/n for n in ['MEMORY-ES.md','template-veto-summary.json','NE-template-runtime-analysis.json','NE-template-regressions.json','protected-template-registry.json']] if p.exists()]
    result=dict(status='NATIVE_ENTRY_PASS_TEMPLATE_CLOSURE_PENDING',source_SHA256=hashlib.sha256(original).hexdigest(),modified_SHA256=hashlib.sha256(modified).hexdigest(),
      DDI_table=dict(RVA=0x12fb0,count=20,entries=ddi),native_entry_tests=trials,original_relocation_count=len(rel(a)),modified_relocation_count=len(rel(b)),all_original_relocation_sites_preserved=True,
      code_regions=[dict(name=s.Name.decode(errors='replace').strip('\0'),RVA=s.VirtualAddress,flags=hex(s.Characteristics)) for s in b.sections],
      permissions='Static section flags recorded; Unicorn maps are test scaffolding and do not certify Windows PTE protections. Existing .386dir is writable+executable. CPU3 path not approved.',
      CPU_selector=dict(RVA=0x15b1f,bytes=b.get_data(0x15b1f,8).hex(),native_family5_tested=True,UP_guard_import_RVA=0x15ab8,removing_import_not_a_386_fix=True),
      template_audit=dict(rooted_instruction_count=len(graph),rooted_BSWAP=bswaps,typed_indirect_code_entries=[0x8538,0x84f4],selector_producer_bytes={hex(at):blob for at,blob in selector_producers.items()},manifest_sha256=hashlib.sha256(manifest_path.read_bytes()).hexdigest(),manifest_sites=catalog_sites,relocated_pointers_near_BSWAP=pointers,copy_or_fill_instructions=copies,indirect_transfers=indirect,
        all_template_consumers_closed=False,integration_veto=True,reason='Local equivalent execution does not certify byte-copy consumers or dynamically generated code. Runtime source-to-destination copy and destination execution still require proof.'),
      DIBENG_lessons=lessons,lessons_applied=['Code copied as data requires byte identity or regeneration proof','Fastload/section bounds and relocation consumers must be preserved','Never fix a loader fault by broadly granting memory permissions','No foreign offsets or certificates imported'],production_promoted=False)
    (O/'VGA-contract-audit.json').write_text(json.dumps(result,indent=2));print('VGA CONTRACT AUDIT',len(trials),'entry/relocation passes;',len(bswaps),'rooted BSWAP;',len(pointers),'nearby relocated pointers; template veto retained',flush=True)

if __name__=='__main__':main()
