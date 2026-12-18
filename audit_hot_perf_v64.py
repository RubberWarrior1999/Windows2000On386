"""Source-bound hot-path inventory; timing and open contracts are separate."""
import collections,hashlib,json
from pathlib import Path
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v64'

def main():
    OUT.mkdir(exist_ok=False)
    attachment=Path('C:/Users/user/.codex/attachments/ecbac48e-771b-4712-a213-10ac78ad0c7c/Texto pegado.txt')
    (OUT/'SOLICITUD.txt').write_bytes(attachment.read_bytes())
    pefile=dependency('pefile');c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);md.detail=True
    active=R/'reports/performance-v62/active';kernel=pefile.PE(str(active/'ntoskrnl.exe'));hal=pefile.PE(str(active/'hal.dll'));k32=pefile.PE(str(active/'kernel32.dll'))
    mpath=R/'installer-v41/ntoskrnl.exe.manifest.json';manifest=json.loads(mpath.read_text());selected=manifest['direct_privileged_backend']['selected']
    counts=json.loads((R/'reports/performance-v63/profile-workload/all-target-counts.json').read_text());byhelper={x['RVA']:x['byte_matches'] for x in counts if x['kind']=='helper_entry'}
    def decode(raw,at):return [dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in md.disasm(raw,at)]
    rows=[]
    for p in selected:
        raw=bytes.fromhex(p['thunk_bytes']);ins=list(md.disasm(raw,p['thunk_rva']));frequency=byhelper[p['thunk_rva']]
        groups=collections.Counter();memory=[];branches=[]
        for i in ins:
            op=i.mnemonic
            group='flags_save_restore' if op in ['pushfd','popfd'] else 'interrupt_control' if op in ['cli','sti'] else 'register_save_restore' if op in ['pushal','popal'] else 'control_transfer' if any(i.group(g) for g in [c.CS_GRP_JUMP,c.CS_GRP_CALL,c.CS_GRP_RET]) else 'other'
            groups[group]+=1
            if op!='lea' and any(o.type==c.x86.X86_OP_MEM for o in i.operands):memory.append(dict(RVA=i.address,assembly=op+' '+i.op_str))
            if i.group(c.CS_GRP_CALL):branches.append(dict(RVA=i.address,target=i.operands[0].imm if i.operands[0].type==c.x86.X86_OP_IMM else None,call_pop_EIP=i.operands[0].type==c.x86.X86_OP_IMM and i.operands[0].imm==i.address+i.size))
        rows.append(dict(site_RVA=p['rva'],helper_RVA=p['thunk_rva'],instruction=p['op'],frequency=frequency,helper_bytes=len(raw),helper_SHA256=hashlib.sha256(raw).hexdigest(),static_instruction_categories=dict(groups),static_memory_operands=memory,calls=branches,exclusive_complete_cycles=None,inclusive_complete_cycles=None,preparation_recovery_cycles=None,full_path_PIT_cycles=None,native_replacement_contract_closed=False,frequency_is_same_operation_as_entry_branch=True))
    rows.sort(key=lambda x:-x['frequency'])
    hot=next(p for p in selected if p['rva']==0x53dcd);decoded=decode(bytes.fromhex(hot['thunk_bytes']),hot['thunk_rva']);restore=next(x['RVA'] for x in decoded if x['assembly'].startswith('mov dword ptr [ebx + 0x53dcd]'))
    guards=[]
    for i in md.disasm(bytes.fromhex(hot['thunk_bytes']),hot['thunk_rva']):
        if i.group(c.CS_GRP_JUMP) and i.mnemonic!='jmp' and i.operands[0].type==c.x86.X86_OP_IMM and i.operands[0].imm==restore:guards.append(dict(RVA=i.address,bytes=i.bytes.hex(),condition=i.mnemonic))
    reasons=['TF_saved_set','address_below_64K','address_in_7fff0000_80000000_gap','crosses_page_4byte','PDE_not_present_RW_or_has_PWT_PCD_PS','user_address_PDE_not_user','PTE_not_present_RW_or_has_PWT_PCD_COW_prototype','user_address_PTE_not_user','physical_frame_outside_32MiB','physical_frame_in_ISA_hole']
    assert len(guards)==len(reasons)
    for g,reason in zip(guards,reasons):g['reason']=reason
    imports=[]
    for d in kernel.DIRECTORY_ENTRY_IMPORT:
        for x in d.imports:
            if x.address-kernel.OPTIONAL_HEADER.ImageBase in [0x638,0x648]:imports.append(dict(IAT_RVA=x.address-kernel.OPTIONAL_HEADER.ImageBase,module=d.dll.decode(),name=x.name.decode()))
    assert {x['name'] for x in imports}=={'ExAcquireFastMutex','ExReleaseFastMutex'}
    release=next(x.address for x in hal.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'ExReleaseFastMutex')
    assert hal.get_data(release,8)==bytes.fromhex('33c08a411c830101')
    functions=dict(PsReferencePrimaryToken=decode(kernel.get_data(0x53da4,0x3b),0x53da4),HAL_ExReleaseFastMutex=decode(hal.get_data(release,0x5b),release),InterlockedIncrement=decode(k32.get_data(0xb5c0,17),0xb5c0),InterlockedDecrement=decode(k32.get_data(0xb5d4,17),0xb5d4))
    record=dict(source_images={x.name:sha(x) for x in [active/'ntoskrnl.exe',active/'hal.dll',active/'kernel32.dll']},manifest_SHA256=sha(mpath),catalog=rows,executed_helpers=sum(x['frequency']>0 for x in rows),calls_counted_once=sum(x['frequency'] for x in rows),hot_helper=dict(site_RVA=hot['rva'],helper_RVA=hot['thunk_rva'],restore_RVA=restore,normal_exit_RVA=0x53dd3,guards=guards,code=decoded),functions=functions,imports=imports,native_ADD_4byte_proposal=dict(RVA=0x53dcd,old='0fc10140',new='f0830101',return_register_differs_before_HAL_entry=True,HAL_first_instruction_kills_EAX_and_arithmetic_flags=True,HAL_first_memory_EA_independent_of_incoming_EAX=True,entries_faults_code_observers_closed=False,integration_approved=False),global_UD_cost_not_inferred_from_counts=True,production_promoted=False)
    (OUT/'hot-audit.json').write_text(json.dumps(record,indent=2));print('V64_HOT_AUDIT',len(rows),record['executed_helpers'],record['calls_counted_once'],'guards',len(guards))

if __name__=='__main__':main()
