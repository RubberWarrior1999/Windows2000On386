"""Bounded export-rooted CFG and conservative reference inventory for CRYPT32.

An unresolved indirect transfer is reported, never treated as an absent entry.
"""
import collections,json,struct
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

OUT=R/'reports/performance-v64/crypt-contracts'

def main():
    p=dependency('pefile');c=dependency('capstone');d=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);d.detail=True
    source=R/'reports/performance-v64/callers/crypt32.dll';pe=p.PE(str(source));base=pe.OPTIONAL_HEADER.ImageBase
    def executable(at):return any(s.VirtualAddress<=at<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000 for s in pe.sections)
    roots={pe.OPTIONAL_HEADER.AddressOfEntryPoint:'PE_entry'}
    exports=[]
    for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if not s.forwarder and executable(s.address):roots[s.address]='export';exports.append(dict(name=s.name.decode() if s.name else s.ordinal,RVA=s.address))
    if hasattr(pe,'DIRECTORY_ENTRY_TLS'):
        at=pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks-base
        for n in range(64):
            ptr=int.from_bytes(pe.get_data(at+4*n,4),'little')
            if not ptr:break
            if executable(ptr-base):roots[ptr-base]='TLS_callback'
    todo=list(roots);decoded={};edges=[];indirect=[];failures=[];overlaps=[];owners={}
    while todo and len(decoded)<180000:
        at=todo.pop()
        if at in decoded:continue
        if not executable(at):continue
        i=next(d.disasm(pe.get_data(at,15),at,count=1),None)
        if i is None:failures.append(at);continue
        decoded[at]=i
        for b in range(at,at+i.size):
            if b in owners and owners[b]!=at:overlaps.append(dict(byte=b,first=owners[b],other=at))
            else:owners[b]=at
        nxt=at+i.size
        if i.group(c.CS_GRP_RET) or i.group(c.CS_GRP_IRET) or i.mnemonic in ['int3','ud2','hlt']:continue
        control=i.group(c.CS_GRP_CALL) or i.group(c.CS_GRP_JUMP)
        if control:
            o=i.operands[0]
            if o.type==c.x86.X86_OP_IMM:
                edges.append(dict(source=at,target=o.imm,kind=i.mnemonic));todo.append(o.imm)
            else:indirect.append(dict(RVA=at,assembly=i.mnemonic+' '+i.op_str,kind='call' if i.group(c.CS_GRP_CALL) else 'jump'))
            if i.mnemonic=='jmp':continue
        todo.append(nxt)
    win=(0xd56a,0xd570);inbounds=[x for x in edges if win[0]<x['target']<win[1]]
    funcrefs=[x for x in edges if x['target'] in [0xd55c,0xd55e]]
    relocated=[];raw_pointers=[];raw_control=[]
    for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in b.entries:
            if e.type==3:
                target=int.from_bytes(pe.get_data(e.rva,4),'little')-base
                if 0xd55c<=target<0xd582:relocated.append(dict(RVA=e.rva,target=target))
    # Scan every byte position for absolute pointers and common USE32 direct branches.
    # False positives remain hints; a negative result is not indirect-entry closure.
    for s in pe.sections:
        raw=s.get_data();start=s.VirtualAddress
        for off in range(max(0,len(raw)-3)):
            v=struct.unpack_from('<I',raw,off)[0]
            if base+win[0]<v<base+win[1]:raw_pointers.append(dict(RVA=start+off,target=v-base,form='absolute'))
            if not s.Characteristics&0x20000000:continue
            op=raw[off];length=None;delta=None
            if op in [0xe8,0xe9] and off+5<=len(raw):length=5;delta=int.from_bytes(raw[off+1:off+5],'little',signed=True)
            elif op==0xeb or 0x70<=op<=0x7f or 0xe0<=op<=0xe3:length=2;delta=int.from_bytes(raw[off+1:off+2],'little',signed=True)
            elif op==0x0f and 0x80<=raw[off+1]<=0x8f and off+6<=len(raw):length=6;delta=int.from_bytes(raw[off+2:off+6],'little',signed=True)
            if length:
                target=(start+off+length+delta)&0xffffffff
                if win[0]<target<win[1]:raw_control.append(dict(RVA=start+off,target=target,at_recovered_instruction=start+off in decoded))
    local=[];queue=[0xd55c];seen=set()
    while queue:
        at=queue.pop()
        if at in seen:continue
        seen.add(at);i=decoded.get(at)
        if i is None:local.append(dict(RVA=at,unavailable=True));continue
        local.append(dict(RVA=at,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str))
        if i.group(c.CS_GRP_RET):continue
        if i.group(c.CS_GRP_JUMP):
            if i.operands[0].type==c.x86.X86_OP_IMM:queue.append(i.operands[0].imm)
            if i.mnemonic=='jmp':continue
        queue.append(at+i.size)
    # Caller FF14 is a public entry shared by three exports, so arbitrary in-process
    # callers exist. Internal direct-call enumeration cannot close object ownership.
    record=dict(source_SHA256=sha(source),source_model_SHA256=sha(__file__),root_count=len(roots),decoded_instructions=len(decoded),pending_budget=len(todo),overlaps=overlaps,decode_failures=failures,
        exports_to_duplicate_wrapper=[x for x in exports if x['RVA']==0xff14],direct_calls_to_internal_function=funcrefs,
        direct_recovered_interior_entries=inbounds,raw_interior_control_hints=raw_control,raw_absolute_interior_pointers=raw_pointers,relocated_pointers_to_function=relocated,
        indirect_calls=len([x for x in indirect if x['kind']=='call']),unresolved_indirect_jumps=[x for x in indirect if x['kind']=='jump'],function=sorted(local,key=lambda x:x['RVA']),
        stack_provenance='ESI comes from the argument to the internal function. The exported duplicate wrapper subtracts 0x30 from its public argument; it does not validate allocator ownership.',
        known_allocator_path='RVA 0x16f77 calls 0x4b90, but not every caller was proved dominated by this allocation.',
        all_reachable_entries_closed=False,all_object_origins_closed=False,code_observers_closed=False,integration_approved=False,production_promoted=False)
    (OUT/'references.json').write_text(json.dumps(record,indent=2))
    print('REFERENCE_AUDIT',len(decoded),'instructions',len(funcrefs),'function refs',len(inbounds),'recovered interior entries',len(raw_control),'raw control hints',len(record['unresolved_indirect_jumps']),'unresolved indirect jumps',flush=True)

if __name__=='__main__':main()
