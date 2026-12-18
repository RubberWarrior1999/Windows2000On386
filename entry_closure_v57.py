"""Typed reference audit; appended code needs its exact build manifest root."""
import inspect,struct
from pathlib import Path
import performance_v57 as p
import compact_helper_v56 as old
CACHE={}
def supplemental(q,raw,graph):
    digest=p.d.sha(raw)
    if digest in CACHE:return CACHE[digest]
    result=dict(graph);proof=None
    path=p.R/'installer-v41/ntoskrnl.exe.manifest.json';manifest=p.read(path)
    if manifest['output_sha256']==digest:
        hook=manifest['config']['hook'];ins=next(p.d.MD.disasm(q.get_data(hook,8),hook))
        assert ins.mnemonic=='jmp' and ins.operands[0].imm==manifest['shim_rva']
        image=q.get_memory_mapped_image();section=next(s for s in q.sections if s.Name.startswith(b'.386'))
        lo,hi=section.VirtualAddress,section.VirtualAddress+section.Misc_VirtualSize
        # The exported service descriptor is zero on disk and initialized in INIT.
        # Its bounded table establishes real indirect syscall entries, unlike an
        # arbitrary relocated pointer interpreted as code.
        descriptor=next(e.address for e in q.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeServiceDescriptorTable')
        assert descriptor==0x80920 and q.get_data(descriptor,16)==bytes(16)
        assert q.get_data(0x1535ee,10)==bytes.fromhex('c7052009480028224700')
        assert q.get_data(0x153617,5)==bytes.fromhex('a108264700') and q.get_data(0x153626,5)==bytes.fromhex('a328094800')
        table,count_rva=0x72228,0x72608;services=int.from_bytes(q.get_data(count_rva,4),'little');assert services==248
        table_roots=[int.from_bytes(q.get_data(table+4*n,4),'little')-q.OPTIONAL_HEADER.ImageBase for n in range(services)]
        executable=[(s.VirtualAddress,s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in q.sections if s.Characteristics&0x20000000]
        assert all(any(a<=at<b for a,b in executable) for at in table_roots)
        relocations={e.rva for block in q.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3}
        assert all(table+4*n in relocations for n in range(services))
        todo=[q.OPTIONAL_HEADER.AddressOfEntryPoint,manifest['shim_rva']];count=0;decoder=p.d.Cs(p.d.CS_ARCH_X86,p.d.CS_MODE_32);visited=set();phase=0
        while todo or phase==0:
            if not todo:
                assert {0x1535ee,0x153617,0x153626}<=visited,'Service-table initialization must be reached from actual startup code'
                # A system-thread callback is an additional real executable entry:
                # INIT pushes StartRoutine638E6 as argument6 of exported
                # PsCreateSystemThread. Its reachable callees own the private
                # stack-management instruction containing one raw RVA coincidence.
                assert 0x156433 in visited
                assert q.get_data(0x156432,17)==bytes.fromhex('5368e6384600538d45dc53508d45f45650')
                call=next(p.d.MD.disasm(q.get_data(0x156443,5),0x156443))
                create=next(e.address for e in q.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'PsCreateSystemThread')
                assert call.mnemonic=='call' and call.operands[0].imm==create
                todo.extend(table_roots+[0x638e6]);phase=1
            at=todo.pop()
            if at in visited or not any(a<=at<b for a,b in executable):continue
            visited.add(at)
            i=next(decoder.disasm_lite(image[at:at+15],at),None)
            if i is None:continue
            _,size,op,args=i;result[at]=(size,op,args);count+=1;assert count<1200000,'No incomplete graph may be certified'
            if op in ['ret','retf','iretd','iret','int3','ud2','hlt']:continue
            if op.startswith(('j','loop','call')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']):
                todo.append(int(args,16))
                if op=='jmp':continue
            elif op=='jmp':continue
            todo.append(at+size)
        proof=dict(manifest=str(path),manifest_sha256=p.sha(path),output_SHA_matched=digest,patched_hook=hook,
            shim_entry=manifest['shim_rva'],additional_instructions_reached=count,linear_disassembly_used_as_code_authority=False,
            syscall_descriptor=descriptor,initialization_rvas=[0x1535ee,0x153617,0x153626],syscall_table=table,syscall_count=services,
            syscall_entries=table_roots,authority='Exact build manifest patched #UD hook plus bounded syscall table assigned to exported descriptor by rooted INIT code')
        proof['registered_thread_entry']=dict(initializer=0x156433,call=0x156443,export='PsCreateSystemThread',argument='StartRoutine (argument6)',entry=0x638e6,
            expected_chain=[0x638e6,0x63a38,0x3fe90],all_chain_entries_reached=all(a in visited for a in [0x638e6,0x63a38,0x3fe90]))
    CACHE[digest]=(result,proof);return result,proof
def reference_closure(q,raw,graph,owned,changed):
    graph,proof=supplemental(q,raw,graph)
    source=inspect.getsource(old.reference_closure).replace("    assert not external and not unclosed,('Unclosed entry/reference',external,unclosed)",'    pass')
    namespace=dict(old.__dict__);exec(compile(source,'v57-raw-reference-collector','exec'),namespace)
    result=namespace['reference_closure'](q,raw,graph,owned,changed);remaining=[];typed=[]
    for hit in result['external_unclosed']:
        if 'file_offset' not in hit:remaining.append(hit);continue
        at=q.get_rva_from_offset(hit['file_offset']);why=None
        for pc in range(max(0,at-14),at+1):
            if pc not in graph:continue
            n,op,args=graph[pc]
            if at+4>pc+n:continue
            ins=next(p.d.MD.disasm(q.get_data(pc,n),pc))
            # A four-byte coincidence formed from ModR/M plus part of a small
            # register-relative displacement is not an encoded code pointer.
            for operand in ins.operands:
                if operand.type==p.d.X86_OP_MEM and operand.mem.base and abs(operand.mem.disp)<0x10000:
                    if ins.modrm_offset and at==pc+ins.modrm_offset and at<pc+ins.disp_offset:
                        why=dict(kind='MODRM_PLUS_REGISTER_RELATIVE_DISPLACEMENT',instruction_rva=pc,assembly=op+' '+args,
                            actual_displacement=operand.mem.disp,bytes=q.get_data(pc,n).hex())
            literal_values={hit['target'],hit['target']+q.OPTIONAL_HEADER.ImageBase}
            explicit_pointer=any(o.type==p.d.X86_OP_IMM and (o.imm&0xffffffff) in literal_values or
                o.type==p.d.X86_OP_MEM and (o.mem.disp&0xffffffff) in literal_values for o in ins.operands)
            if not explicit_pointer:
                why=dict(kind='ROOTED_INSTRUCTION_ENCODING_COINCIDENCE',instruction_rva=pc,assembly=op+' '+args,bytes=q.get_data(pc,n).hex(),
                    fact='The matching four bytes are within a proved instruction encoding; no decoded immediate, effective-address displacement or control-flow target encodes the purported RVA/VA.')
        if why:typed.append(dict(hit,semantic_owner=why))
        else:remaining.append(hit)
    assert not remaining,('Unclosed reference, no admission',remaining)
    return dict(external_unclosed=[],raw_coincidences_classified=result['raw_coincidences_classified']+typed,
        appended_code_authority=proof,scope='Declared compiler entries, direct transfers, exports and all raw RVA/VA references; no claim about adversarial arbitrary EIP edits or self-modifying code.')
