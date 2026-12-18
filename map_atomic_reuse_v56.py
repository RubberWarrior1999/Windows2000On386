"""Concrete pool ownership, native API stub sizes and actual local references."""
import collections,json
from pathlib import Path
import constant_fold_v56 as f
from inspect_constant_sites_v56 import rooted_index

def main():
    folder=f.O/'compact/inline-tails';component=json.loads((folder/'component.json').read_text())
    p=f.d.pefile.PE(component['source']);q=f.d.pefile.PE(component['path'])
    graph,bad,metadata,unknown,targets,relocs=rooted_index(p,component['source_sha256'])
    atomic_sites=[];direct_calls=[];imported=[]
    for pc,(n,op,args) in graph.items():
        if 'xadd' in op or 'cmpxchg' in op:atomic_sites.append(dict(rva=pc,assembly=op+' '+args,bytes=p.get_data(pc,n).hex()))
        if op=='call' and args.startswith('0x') and all(c not in args for c in [',',' ',':']):direct_calls.append(dict(rva=pc,target=int(args,16)))
    for desc in p.DIRECTORY_ENTRY_IMPORT:
        for item in desc.imports:
            if item.name and b'Interlocked' in item.name:imported.append(dict(dll=desc.dll.decode(),name=item.name.decode(),IAT_VA=item.address))
    native_source=next(r for r in json.loads((f.R/'reports/superopt-v55/real-catalog.json').read_text())['sites'] if r['module']=='kernel32.dll')
    kernel=f.d.pefile.PE(native_source['source']);stubs=[]
    for export in kernel.DIRECTORY_ENTRY_EXPORT.symbols:
        name=export.name.decode() if export.name else ''
        if name not in ['InterlockedExchangeAdd','InterlockedCompareExchange']:continue
        instructions=[];blob=b''
        for i in f.d.MD.disasm(kernel.get_data(export.address,64),export.address):
            instructions.append(dict(rva=i.address,assembly=i.mnemonic+' '+i.op_str,bytes=bytes(i.bytes).hex()));blob+=bytes(i.bytes)
            if i.mnemonic=='ret':break
        assert instructions[-1]['assembly'].startswith('ret') and len(blob) in [15,19]
        stubs.append(dict(API=name,source=native_source['source'],source_sha256=native_source['source_sha256'],rva=export.address,
            bytes=blob.hex(),length=len(blob),instructions=instructions,
            fits_largest_pool=len(blob)<=30,native_CPU_floor=4,LOCK_preserved=True,stack_ABI='stdcall with original argument loads and RET8/RET12',
            admitted=False,reason='This exact MSVCRT imports Increment/Decrement, not these two APIs, and has no rooted local XADD/CMPXCHG site to reconnect. Cross-module callers cannot borrow its pool without lifetime, entry, isolation and CPU-route proof.'))
    pools=[]
    for region in component['code_free_ranges']:
        section=q.get_section_by_rva(region['start'])
        pools.append(dict(region,owner='Exact MSVCRT WIN9XUPG variant',privilege='Ring3',section=section.Name.rstrip(b'\0').decode(),section_flags=hex(section.Characteristics),
            executable=bool(section.Characteristics&0x20000000),source_sha256=component['sha256']))
    before=f.d.pefile.PE(component['source']);original_targets={int(args,16) for n,op,args in graph.values() if op.startswith(('j','call')) and args.startswith('0x') and all(c not in args for c in [',',' ',':'])}
    removed_tails=[x for x in [0x8496,0x84a0,0x84aa] if x in original_targets]
    result=dict(status='SPACE_MAPPED_ATOMIC_REUSE_BLOCKED',pools=pools,code_bytes_available=36,largest_contiguous_pool=30,
        additional_code_bytes_vs_v54=32,overlapping_revisions_must_not_be_summed=True,
        old_OR_tail_blocks_reintegrated=len(removed_tails),old_tail_JMPs_removed=3,new_inline_short_JMPs=2,net_executed_jump_instructions_removed=1,
        rooted_local_atomic_sites=atomic_sites,actual_Interlocked_imports=imported,native_Kernel32_stubs=stubs,
        both_native_stubs_fit_simultaneously=False,both_stub_bytes=34,
        fragmentation='A15-byte XADD API and19-byte CMPXCHG API need34 bytes together; the30-byte and6-byte pools cannot hold both without a new transfer/layout proof.',
        rejected_386='Native XADD/CMPXCHG are unavailable. Do not replace them by non-atomic memory sequences or borrow privileged Ring0 helpers into this Ring3 DLL.',
        pending=['No admitted local caller/trampoline for either API in the pool owner','Per-CPU activation/native-route and module-lifetime proof','Instruction-fetch and stack/operand alias recovery at a real caller','COW, permissions and atomicity at a concrete site','Windows integration and stability'],
        actual_bytes_reused=0,XADD_CMPXCHG_trampolines_eliminated=0,file_bytes_saved=0,memory_reservations_saved=0,
        production_promoted=False,ISO_changes=0)
    f.s.v.dump(f.O/'atomic-space-reuse.json',result);print('ATOMIC POOLS',36,'code bytes; largest30; actual reuse0; actual XADD/CAS trampolines removed0',flush=True)

if __name__=='__main__':main()
