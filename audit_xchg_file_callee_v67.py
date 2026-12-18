"""Narrow an existing FILE_OBJECT caller obligation; never patch kernel code."""
import hashlib
import json
import shutil
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,RESERVE,sha


def main():
    quiet=OUT/'original-boot/run22/measurement-quiet.json'
    if quiet.exists() and json.loads(quiet.read_text()).get('quiet'):
        print('DEFERRED_MEASUREMENT_QUIET');return None
    dest=OUT/'existing-XCHG-NtReadFile-readonly-callee.json';assert not dest.exists()
    assert shutil.disk_usage(OUT).free>=RESERVE
    parent=OUT/'existing-XCHG-NtReadFile-caller-r2.json';pinfo=json.loads(parent.read_text())
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/V66KRNL.EXE')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();assert digest==pinfo['source_kernel_SHA256']
    pe=dependency('pefile').PE(data=raw);cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    roots=[0x1e7f0,0x244da,0x1e736];functions=[]
    for root in roots:
        todo=[root];nodes={};calls=[];reads=[];stack=[]
        while todo:
            pc=todo.pop()
            if pc in nodes:continue
            assert root<=pc<root+0x100 and len(nodes)<100
            i=next(md.disasm(pe.get_data(pc,15),pc));nodes[pc]=i
            assert i.mnemonic in ['push','pop','mov','test','cmp','jmp','je','jne','cli','sti','xor','ret','call']
            for index,operand in enumerate(i.operands):
                if operand.type!=cs.x86.X86_OP_MEM:continue
                # These functions use memory only as sources/comparands. Decode
                # direction explicitly rather than relying on access flags alone.
                assert i.mnemonic in ['mov','test','cmp']
                assert i.mnemonic!='mov' or index!=0,('Nonstack memory write',hex(pc),i.op_str)
                assert not operand.access & cs.CS_AC_WRITE
                reads.append(dict(RVA=pc,bytes=operand.size,operand=i.op_str))
            if i.mnemonic in ['push','pop','call','ret']:
                stack.append(dict(RVA=pc,operation=i.mnemonic,operand=i.op_str))
            if i.mnemonic=='call':
                assert i.operands[0].type==cs.x86.X86_OP_IMM
                target=i.operands[0].imm;assert root==0x1e7f0 and target in roots[1:]
                calls.append(dict(RVA=pc,target_RVA=target))
            if i.mnemonic=='ret':continue
            if i.mnemonic.startswith('j'):
                assert i.operands[0].type==cs.x86.X86_OP_IMM;todo.append(i.operands[0].imm)
                if i.mnemonic=='jmp':continue
            todo.append(pc+i.size)
        functions.append(dict(entry_RVA=root,instructions=[dict(RVA=pc,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for pc,i in sorted(nodes.items())],
                              direct_calls=calls,data_reads=reads,private_stack_operations=stack,
                              nonstack_memory_writes=0,indirect_calls_or_jumps=0,
                              IF_manipulating_instructions=[pc for pc,i in nodes.items() if i.mnemonic in ['cli','sti']]))
    assert sorted(c['target_RVA'] for c in functions[0]['direct_calls'])==sorted(roots[1:])
    # Separate finding, not an assumed allocation proof: preserve the real init
    # site's zero-valued local field and its later File-type creation call.
    zero=next(md.disasm(pe.get_data(0x14ab28,15),0x14ab28));store=next(md.disasm(pe.get_data(0x14ab31,15),0x14ab31))
    assert (zero.mnemonic,zero.op_str)==('xor','ebx, ebx')
    assert (store.mnemonic,store.op_str)==('mov','dword ptr [ebp - 0x34], ebx')
    assert pe.get_data(0x14ac8a,5).hex()=='68687f4700'
    assert pe.get_data(0x14accd,5).hex()=='e8d6d1f8ff'
    result=dict(status='EXISTING_SITE_RELATED_DEVICE_CALLEE_NONSTACK_WRITE_EXCLUSION_PASS_CONDITIONAL',
                analysis_source_SHA256=sha(Path(__file__)),source_kernel_SHA256=digest,parent_caller_audit_SHA256=sha(parent),
                existing_site_RVA=0xaab4b,functions=functions,
                discharged_property='IoGetRelatedDeviceObject and both direct callees do not write nonstack memory on their ordinary instruction paths. Thus they cannot decrement the referenced FILE_OBJECT header count by a data store in this closure.',
                preconditions=['Valid ordinary kernel call/return stack, disjoint from FILE_OBJECT/device/global storage.',
                               'Only normal decoded paths, immutable code, readable device linkage; exception/interrupt handlers are outside this data-write exclusion.'],
                IF_effects_of_existing_callee_retained=True,callee_is_not_claimed_side_effect_free_in_all_senses=True,
                new_type_initialization_finding=dict(function_prologue_candidate_RVA=0x14aafa,initializer_local_offset=-0x54,
                    zero_assignment_RVA=0x14ab31,local_field_offset=-0x34,offset_within_initializer=0x20,
                    File_type_output_address_push_RVA=0x14ac8a,ObCreateObjectType_call_RVA=0x14accd,
                    source_call_target_RVA=0xd7ea8,
                    still_unproved='Meaning/consumption and preservation of field+0x20 across prior calls. Do not infer NonPagedPool allocation or permissions from this local zero alone.'),
                remaining=['Other four caller calls and exception paths.','Object allocation/pool/page permissions/COW/width and lifetime composition.','Complete entry closure, recovery/ordering, measured costs and private Windows integration.'],
                documentation_context=dict(url='https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object',
                    scope='Modern documentation identifies Busy as the synchronous-use system member. It does not prove this exact Windows2000 layout/pool/permissions; read-only to drivers does not mean a read-only MM page.'),
                new_catalog_entries=0,kernel_modified=False,system_integration_admitted=False,new_dynamic_frequency_measured=False)
    dest.write_text(json.dumps(result,indent=2));print(result['status']);return result


if __name__=='__main__':main()
