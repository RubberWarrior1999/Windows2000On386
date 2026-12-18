"""Equal-size remainder replacements and real kernel function compaction."""
import collections,struct
from pathlib import Path
import performance_v57 as p
from inspect_constant_sites_v56 import rooted_index,direct
from entry_closure_v57 import reference_closure
OUT=p.R/'installer-v57-performance-lab'

def checksum(raw):
    q=p.d.pefile.PE(data=bytes(raw));struct.pack_into('<I',raw,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum());return raw
def kernel_proofs():
    old=bytes.fromhex('6bf61c6bc01c3bf0')
    programs={'single-product':p.asm('imul eax,eax,28;lea esi,[eax+eax-28];cmp esi,eax'),
        'zero-MUL':p.asm('lea eax,[edi+edi*2];lea eax,[edi+eax*2];shl eax,2;lea esi,[eax+eax-28];cmp esi,eax')}
    rows=[]
    for name,new in programs.items():
        proof=p.prove_substitution(old,new,'kernel28-'+name,[('esi',2*p.z.BitVec('edi',32)-1),('eax',p.z.BitVec('edi',32))]);assert proof['proved']
        rows.append(dict(name=name,old=old.hex(),new=new.hex(),proof=proof,old_bytes=8,new_bytes=len(new),
            precondition='ESI=2*EDI-1 and EAX=EDI from original LEA/MOV, both before the unchanged stack spill.',
            normal_memory_order='The spill remains before all replacement arithmetic; no new memory operation.',
            production_promoted=False))
    # Deleted LEAs only write ECX, immediately overwritten by the same absolute32-bit load.
    value=p.z.BitVec('same_absolute_load',32);a=p.s.execute(p.asm('lea ecx,[ecx+eax+16]'));b=p.s.execute(b'')
    a['regs']['ecx']=value;b['regs']['ecx']=value
    solver=p.z.Solver();solver.add(p.z.Or(*([a['regs'][r]!=b['regs'][r] for r in p.s.R]+[a['flags'][f]!=b['flags'][f] for f in p.s.m.FLAGS])))
    dead=p.query(solver,'dead-LEA-before-absolute-load','unsat')
    return rows,dict(dead,common_read='Same relocated absolute address, same width32 and permissions. A fault retries the common load, which ignores incoming ECX.',
        accepted_intermediate_difference='Dead ECX differs before the absolute load, including its fault context; the effective address and all live inputs are equal. After transparent retry all GPR/flags match.',
        no_additional_memory_faults=True)

def build_kernel_relayout_pending(source,program,dead_proof):
    raw=Path(source['source']).read_bytes();assert p.sha(source['source'])==source['source_sha256'];q=p.d.pefile.PE(data=raw)
    graph,bad,metadata,unknown,roots,relocs=rooted_index(q,source['source_sha256'])
    lo,hi=0x15bfe,0x15e9f;owned={};todo=[lo]
    while todo:
        pc=todo.pop()
        if pc in owned:continue
        assert lo<=pc<hi and pc in graph and pc not in bad,(hex(pc),'not closed function code')
        size,op,args=graph[pc];ins=next(p.d.MD.disasm(q.get_data(pc,size),pc));owned[pc]=ins
        if op.startswith('ret'):continue
        if op.startswith(('j','loop')):
            target=direct(op,args);assert target is not None
            todo.append(target)
            if op=='jmp':continue
        todo.append(pc+size)
    assert set(range(lo,hi))==set(b for pc,i in owned.items() for b in range(pc,pc+i.size))
    assert bytes(owned[0x15e6c].bytes)==bytes.fromhex('8d4c0110') and bytes(owned[0x15e80].bytes)==bytes.fromhex('8d4c0104')
    for at in [0x15e6c,0x15e80]:
        following=owned[at+4];assert following.mnemonic=='mov' and following.op_str=='ecx, dword ptr [0x474c8c]'
    assert q.get_data(0x15ca9,9)==bytes.fromhex('8d743fff8bc78975ec')
    # Context definitions must dominate the multiplication slice; no caller may
    # enter the original MOV/spill/MUL interior with arbitrary inputs.
    context={at:owned[at] for at in [0x15ca9,0x15cad,0x15caf]}
    ctxt_closure=reference_closure(q,raw,graph,context,{0x15cad,0x15caf,0x15cb2,0x15cb5,0x15cb8})
    mapping={};atoms=[];cursor=lo;removed={0x15cb5,0x15cb8,0x15e6c,0x15e80}
    for pc,ins in sorted(owned.items()):
        mapping[pc]=cursor
        if pc in removed:continue
        blob=bytes.fromhex(program['new']) if pc==0x15cb2 else bytes(ins.bytes)
        atoms.append(dict(old=pc,new=cursor,blob=blob,replacement=pc==0x15cb2));cursor+=len(blob)
    assert cursor<=hi,'Compaction must fit the original function without new sections'
    changed={pc for pc in owned if mapping[pc]!=pc}|removed
    closure=reference_closure(q,raw,graph,owned,changed)
    modified=bytearray(raw);emitted=[];relocation_map={}
    for atom in atoms:
        old,new,blob=atom['old'],atom['new'],atom['blob'];ins=owned[old]
        if not atom['replacement'] and ins.mnemonic.startswith(('j','loop','call')):
            target=direct(ins.mnemonic,ins.op_str)
            if target is not None:
                destination=mapping.get(target,target);delta=destination-(new+len(blob));offset=ins.imm_offset
                assert ins.imm_size in [1,4]
                if ins.imm_size==1:assert -128<=delta<=127;blob=blob[:offset]+bytes([delta&255])+blob[offset+1:]
                else:blob=blob[:offset]+struct.pack('<I',delta&0xffffffff)+blob[offset+4:]
        if not atom['replacement']:
            for relocation in relocs:
                if old<=relocation<old+ins.size:relocation_map[relocation]=new+(relocation-old)
        at=q.get_offset_from_rva(new);modified[at:at+len(blob)]=blob
        emitted.append(dict(old_rva=old,new_rva=new,old_bytes=bytes(ins.bytes).hex(),new_bytes=blob.hex()))
    changed_relocs=[]
    for block in q.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            if entry.rva not in relocation_map:continue
            new=relocation_map[entry.rva];assert new>>12==entry.rva>>12
            struct.pack_into('<H',modified,entry.struct.get_file_offset(),(entry.type<<12)|(new&4095))
            if new!=entry.rva:changed_relocs.append(dict(old=entry.rva,new=new,file_offset=entry.struct.get_file_offset()))
    modified=checksum(modified);folder=OUT/('kernel28-'+program['name']);folder.mkdir(parents=True,exist_ok=True);path=folder/'ntoskrnl.exe';path.write_bytes(modified)
    result=p.d.pefile.PE(data=bytes(modified));new_relocs={entry.rva for block in result.DIRECTORY_ENTRY_BASERELOC for entry in block.entries if entry.type}
    assert new_relocs=={relocation_map.get(at,at) for at in relocs}
    assert len(modified)==len(raw) and result.OPTIONAL_HEADER.SizeOfImage==q.OPTIONAL_HEADER.SizeOfImage
    assert result.get_data(0x15ca9,9)==q.get_data(0x15ca9,9)
    for atom in emitted:
        assert result.get_data(atom['new_rva'],len(bytes.fromhex(atom['new_bytes'])))==bytes.fromhex(atom['new_bytes'])
    return dict(status='BUILT_LAYOUT_CLOSED_PENDING_RUNTIME_COMPONENT_TESTS',name=program['name'],module='ntoskrnl.exe',source=source['source'],
        source_sha256=source['source_sha256'],path=str(path),sha256=p.sha(path),function_entry=lo,old_end=hi,new_end=cursor,
        original_instruction_count=len(owned),emitted_atoms=len(atoms),mapping={hex(a):hex(b) for a,b in mapping.items()},instructions=emitted,
        unchanged_precondition_and_spill=[hex(at) for at in context],context_closure=ctxt_closure,reference_closure=closure,
        memory_operand_relocation_fields_moved=changed_relocs,relocations_retargeted=len(changed_relocs),
        code_bytes_recovered=hi-cursor,new_sections=0,file_growth=0,executable_NOP_added=0,extra_jumps=0,
        original_diagnostic_preserved=True,arithmetic=program,dead_LEAs_removed=[0x15e6c,0x15e80],dead_LEA_proof=dead_proof,
        production_promoted=False,ISO_changes=0)

def build_kernel_exact(source):
    raw=Path(source['source']).read_bytes();assert p.sha(source['source'])==source['source_sha256'];q=p.d.pefile.PE(data=raw)
    at=0x15ca9;old=q.get_data(at,17);assert old.hex()=='8d743fff8bc78975ec6bf61c6bc01c3bf0'
    new=p.asm('lea esi,[edi+edi-1];mov dword ptr [ebp-0x14],esi;imul esi,edi,28;lea eax,[esi+esi-28]')+bytes.fromhex('96')+old[-2:]
    assert len(new)==17 and new[-2:]==old[-2:]
    old_regs=old[:6]+old[9:];new_regs=new[:4]+new[7:]
    proof=p.prove_substitution(old_regs,new_regs,'kernel28-equal-size-shared-product',[]);assert proof['proved']
    graph,bad,metadata,unknown,roots,relocs=rooted_index(q,source['source_sha256'])
    owned={pc:next(p.d.MD.disasm(q.get_data(pc,n),pc)) for pc,(n,op,args) in graph.items() if at<=pc<at+17}
    assert len(owned)==6 and not set(owned)&bad and not any(at<=r<at+17 for r in relocs)
    closure=reference_closure(q,raw,graph,owned,{0x15cad,0x15caf,0x15cb2,0x15cb5})
    modified=bytearray(raw);off=q.get_offset_from_rva(at);modified[off:off+17]=new;modified=checksum(modified)
    folder=OUT/'kernel28-equal-size';folder.mkdir(parents=True,exist_ok=True);path=folder/'ntoskrnl.exe';path.write_bytes(modified)
    assert len(modified)==len(raw)
    return dict(status='BUILT_EQUAL_SIZE_COMPONENT_PENDING_RUNTIME_TESTS',name='equal-size-shared-product',module='ntoskrnl.exe',
        source=source['source'],source_sha256=source['source_sha256'],path=str(path),sha256=p.sha(path),rva=at,file_offset=off,
        old=old.hex(),new=new.hex(),old_bytes=17,new_bytes=17,old_instruction_count=6,new_instruction_count=6,
        final_CMP_address_preserved=0x15cb8,all_function_addresses_outside_window_preserved=True,
        proof=proof,old_register_program=old_regs.hex(),new_register_program=new_regs.hex(),reference_closure=closure,
        common_write=dict(old_rva=0x15caf,new_rva=0x15cad,width=32,address='EBP-14h',value='2*EDI-1 modulo2^32',
            same_address_width_value_and_permissions=True,no_added_memory_access=True,
            accepted_intermediate_difference='At a spill fault EAX can differ. It is dead before the new LEA, is not a store input or address input, and is overwritten before any subsequent observation. Retrying the faulting store preserves the live state.'),
        source_diagnostic_preserved=True,memory_fault_transparent_resume_pending=True,relocations_moved=0,extra_jumps=0,new_NOP=0,file_growth=0,
        no_atomic_instruction_or_shared_memory_order_changed=True,production_promoted=False,ISO_changes=0)

def build_kernel32(candidates):
    catalog=p.read(p.R/'reports/superopt-v55/real-catalog.json')['sites'];digests=set(s['source_sha256'] for c in candidates for s in c['source_sites']);rows=[]
    for digest in sorted(digests):
        source=next(s for s in catalog if s['source_sha256']==digest);raw=Path(source['source']).read_bytes();assert p.sha(source['source'])==digest
        q=p.d.pefile.PE(data=raw);graph,bad,metadata,unknown,roots,relocs=rooted_index(q,digest);modified=bytearray(raw);changes=[]
        for candidate in candidates:
            site=next(s for s in candidate['source_sites'] if s['source_sha256']==digest);at=site['rva'];size=candidate['bytes']
            assert q.get_data(at,size).hex()==candidate['old'] and not any(at<=r<at+size for r in relocs)
            start=0x4d896 if candidate['name'].endswith('100') else 0x4d910
            expected=(bytes.fromhex('6a6433d2ab8bc359f7f133f63bc6746a') if start==0x4d896 else bytes.fromhex('6a0a8bc333d259f7f1b9d90500003bc67453'))
            assert q.get_data(start,at-start)==expected
            owned={pc:next(p.d.MD.disasm(q.get_data(pc,n),pc)) for pc,(n,op,args) in graph.items() if start<=pc<at+size}
            assert start in owned and at in owned and not set(owned)&bad
            if start==0x4d896:
                # Include the real frame/EDI definitions. An arbitrary entry at
                # PUSH100 could otherwise make STOSD overwrite its saved divisor.
                function_owned={pc:next(p.d.MD.disasm(q.get_data(pc,n),pc)) for pc,(n,op,args) in graph.items() if 0x4d866<=pc<0x4da5e}
                assert q.get_data(0x4d866,6)==bytes.fromhex('558bec83ec20')
                assert q.get_data(0x4d87f,3)==bytes.fromhex('575653') and q.get_data(0x4d890,6)==bytes.fromhex('33c08d7df4ab')
                prefix_entries={pc for pc in function_owned if 0x4d866<pc<at+size}
                closure=reference_closure(q,raw,graph,function_owned,prefix_entries)
                ebp=p.z.BitVec('caller_frame',32);overlap=p.z.Solver();overlap.add(p.z.Or(ebp-48==ebp-8,ebp-48==ebp-16))
                no_alias=p.query(overlap,'DIV100-saved-divisor-versus-STOSD','unsat')
            else:closure=reference_closure(q,raw,graph,owned,set(owned)-{start});no_alias=None
            # For DIV100, the intervening STOSD is at EBP-8 (or EBP-16 with DF),
            # whereas the saved divisor lies at EBP-48: it cannot alias POP ECX.
            context=dict(start=start,bytes=expected.hex(),divisor=100 if start==0x4d896 else 10,
                dividend_EAX_equals_EBX=True,EDX_zero=True,ECX_exact_divisor_from_matched_PUSH_POP=True,
                intervening_STOSD_cannot_alias_saved_divisor=True,frame_alias_proof=no_alias,no_bypassing_declared_entries=closure)
            off=q.get_offset_from_rva(at);modified[off:off+size]=bytes.fromhex(candidate['new'])
            changes.append(dict(candidate,context=context,rva=at,file_offset=off))
        modified=checksum(modified);folder=OUT/'kernel32'/digest[:16];folder.mkdir(parents=True,exist_ok=True);path=folder/'kernel32.dll';path.write_bytes(modified)
        assert len(modified)==len(raw)
        rows.append(dict(status='BUILT_EQUAL_SIZE_COMPONENT_PENDING_RUNTIME_TESTS',module='kernel32.dll',source=source['source'],source_sha256=digest,
            path=str(path),sha256=p.sha(path),changes=changes,new_sections=0,file_growth=0,extra_jumps=0,new_NOP=0,
            source_routing='Match the complete source SHA; do not mix language/build variants.',production_promoted=False,ISO_changes=0))
    return rows

def main():
    OUT.mkdir(exist_ok=True);programs,dead=kernel_proofs();source=p.read(p.V56/'target-proofs.json')['kernel_fold'][0]
    # Do not admit wide relayouts while their global raw references remain untyped.
    p.dump(p.O/'kernel28-wide-relayout-rejected.json',dict(status='NOT_INTEGRATED_UNCLOSED_REFERENCE_OWNERSHIP',candidates=programs,
        dead_LEA_identity=dead,reason='Six raw RVA coincidences still require independent code/data ownership. Prefer the equal-size shared product; do not weaken the entry audit to accept a relayout.',
        remaining_file_offsets=[95303,640725,769927,1110632,1454983,347641]))
    kernels=[build_kernel_exact(source)]
    users=build_kernel32(p.read(p.O/'remainder-chain-proofs.json')['candidates'])
    p.dump(p.O/'arithmetic-components.json',dict(status='BUILT_PENDING_RUNTIME_TESTS',kernels=kernels,kernel32=users,
        active_ISO_changed=False,strict_reference_changed=False,production_promoted=False))
    print('V57 COMPONENTS BUILT: equal-size shared kernel product, two source-matched KERNEL32 variants; no file growth')

if __name__=='__main__':main()
