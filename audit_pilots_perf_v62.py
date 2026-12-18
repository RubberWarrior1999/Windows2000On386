"""Source-bound arithmetic pilots. No all-indirect-entry certificate inferred."""
import json,struct
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
from portable_arithmetic_proofs_v56 import dependency
from portable_division_audit_v57 import graphs
OUT=R/'reports/performance-v62';e.OUT=OUT

def main():
    inventory=json.loads((OUT/'active-inventory.json').read_text())['images'];rows=[]
    row=next(x for x in inventory if x['module']=='ntdll.dll');p=dependency('pefile').PE(row['path']);assert sha(row['path'])==row['sha256']
    prefix=bytes.fromhex('6681e100806681e90080');neg=bytes.fromhex('66f7d9');lea=bytes.fromhex('668d09');assert p.get_data(0x16096,13)==prefix+neg
    replacement=e.prove(prefix+neg,prefix+lea)
    removal=e.prove(prefix+neg,prefix)
    arbitrary=e.prove(neg,lea)
    assert replacement['proved'] and removal['proved'] and arbitrary['result']=='sat'
    assert [i.size for i in e.s.m.instructions(prefix+neg)]==[i.size for i in e.s.m.instructions(prefix+lea)]
    # Every boundary preceding NEG is byte identical. This last equality closes
    # the value/flag boundary after it, only when the prefix has executed.
    condition=(e.INITIAL['regs']['ecx'] & 0xffff)==0x8000
    # Even a restricted value alone does not constrain incoming flags.
    partial_entry=e.prove(neg,lea,precondition=condition);assert partial_entry['result']=='sat'
    gs,raw=graphs(row['path']);g=gs[0];start,end=0x1608e,0x160c2
    instructions=[i for a,i in sorted(g['ins'].items()) if start<=a<end]
    assert sum(i.size for i in instructions)==end-start
    edges=[]
    for a,i in g['ins'].items():
        if i.mnemonic.startswith(('j','call','loop')) and len(i.operands)==1 and i.operands[0].type==2:
            t=i.operands[0].imm
            if start<=t<end:edges.append(dict(source=a,target=t,interior=t!=start,outside=not(start<=a<end)))
    exports=[dict(name=(x.name or b'').decode(errors='replace'),RVA=x.address) for x in p.DIRECTORY_ENTRY_EXPORT.symbols if start<=x.address<end]
    fixups=[x for x in sorted(g['fixups']) if start<=x<end]
    refs=[]
    # Conservative raw pointer search is evidence, not a complete analysis of
    # computed pointers, other modules, NtContinue or code observers.
    for rva in range(start+1,end):
        for kind,value in [('RVA',rva),('VA',p.OPTIONAL_HEADER.ImageBase+rva)]:
            needle=struct.pack('<I',value);off=raw.find(needle)
            while off!=-1:
                refs.append(dict(target=rva,kind=kind,file_offset=off));off=raw.find(needle,off+1)
    window=dict(module=row['module'],SHA256=row['sha256'],function_RVA=start,function_end_exclusive=end,site_RVA=0x160a0,
        original=neg.hex(),equal_size_alternative=lea.hex(),whole_prefix=prefix.hex(),all_256_GPR_bits_and_six_flags=replacement,
        removal_proof=removal,arbitrary_interior_entry_counterexample=arbitrary,value_only_entry_counterexample=partial_entry,
        instruction_boundaries_equal=True,data_memory_events_added=False,exports=exports,direct_edges=edges,fixup_bytes_in_function=fixups,
        literal_interior_pointer_matches=refs,unknown_indirect_jumps_module=len(g['unknown']),ambiguous_instruction_sites=[a for a in g['bad'] if start<=a<end],
        function_disassembly=[dict(RVA=i.address,bytes=bytes(i.bytes).hex(),assembly=i.mnemonic+' '+i.op_str) for i in instructions],
        equal_size_bytes_recovered=0,removal_potential_bytes=3,certified_assignable_bytes=0,
        open_contracts=['All external indirect entries and code observers','Instruction-fetch and asynchronous contexts for compacted variant','Windows component A/B and performance benefit'],
        global_binary_integration_approved=False,production_promoted=False)
    rows.append(window)
    k=next(x for x in inventory if x['module']=='kernel32.dll');pe=dependency('pefile').PE(k['path']);assert sha(k['path'])==k['sha256']
    original=pe.get_data(0x3636e,18);assert original.hex()=='8d340183e603f7de83e60303ce8d34d103f0'
    alternative=original[:3]+original[6:];proof=e.prove(original,alternative);assert proof['proved']
    rows.append(dict(module=k['module'],SHA256=k['sha256'],RVA=0x3636e,original=original.hex(),alternative=alternative.hex(),proof=proof,
        same_identity_as_v57=True,potential_bytes=3,certified_assignable_bytes=0,
        open_contracts=['All entries and indirect references','Compaction and code observers','Memory and asynchronous exception context','Active-context PIT and Windows A/B'],production_promoted=False))
    target=OUT/'pilots';target.mkdir(exist_ok=True);(target/'audit.json').write_text(json.dumps(dict(pilots=rows,source='Protected installed binary tree; running RAM identity is attested separately'),indent=2))
    print('PILOTS',len(rows),'NTDLL prefix proofs UNSAT; interior entries SAT; active KERNEL32 UNSAT',flush=True)
if __name__=='__main__':main()
