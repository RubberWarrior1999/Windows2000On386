"""Bind FILE_OBJECT allocation/Busy bounds to the exact retained NT5 image.

This is a typed allocator lemma, not a global MM/fault/integration certificate.
"""
import hashlib
import json
from pathlib import Path
import validate_compact_v56 as v
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,admit,sha


def main():
    out=OUT/'existing-XCHG-File-allocation-contract';assert not out.exists();admit(3<<20);out.mkdir()
    (out/'analysis-source.py').write_bytes(Path(__file__).read_bytes())
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/V66KRNL.EXE')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();assert digest=='cbfcd8b7d0d4c2843a875af359810a2b414e4828cb067a34dc09aee3724c1f6c'
    pe=dependency('pefile').PE(data=raw);md=v.f.d.MD
    signatures=[]
    def instruction(at,mnemonic,operand):
        i=next(md.disasm(pe.get_data(at,15),at));assert (i.mnemonic,i.op_str)==(mnemonic,operand),(hex(at),i.mnemonic,i.op_str)
        signatures.append(dict(RVA=at,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str));return i
    # Initialization input +20 is explicitly captured and stored at type object +80.
    instruction(0x14ab28,'xor','ebx, ebx');instruction(0x14ab31,'mov','dword ptr [ebp - 0x34], ebx')
    instruction(0x14ac8a,'push','0x477f68');instruction(0x14accd,'call','0xd7ea8')
    instruction(0xd7eae,'mov','eax, dword ptr [ebp + 0xc]')
    instruction(0xd7eb6,'mov','ecx, dword ptr [eax + 0x20]')
    instruction(0xd7ebe,'mov','dword ptr [ebp - 4], ecx')
    instruction(0xd8128,'mov','esi, dword ptr [ebp + 0xc]')
    instruction(0xd812b,'push','0x13');instruction(0xd812d,'lea','edi, [ebx + 0x60]')
    instruction(0xd8131,'rep movsd','dword ptr es:[edi], dword ptr [esi]')
    instruction(0xd8133,'mov','esi, dword ptr [ebp - 4]')
    instruction(0xd8136,'mov','dword ptr [ebx + 0x80], esi')
    # The ordinary allocator consumes that exact +80 field, not a presumed layout.
    instruction(0xd7b17,'mov','edi, dword ptr [ebp + 0x10]')
    instruction(0xd7bb5,'cmp','dword ptr [edi + 0x80], esi')
    instruction(0xd7bbb,'je','0xd7bc2');instruction(0xd7bc2,'xor','edx, edx')
    instruction(0xd7bdf,'push','edx');instruction(0xd7be0,'call','0x6a540')
    instruction(0xd7770,'push','dword ptr [ebp + 0x1c]')
    instruction(0xd7777,'push','edi');instruction(0xd777c,'call','0xd7b04')
    instruction(0xd7bd9,'mov','eax, dword ptr [ebp + 0x18]')
    instruction(0xd7bdc,'add','ecx, eax');instruction(0xd7bde,'push','ecx')
    instruction(0xd778d,'lea','ecx, [eax + 0x18]')
    # Two stream constructors pass 70h; ordinary open passes 70h or7Ch.
    instruction(0x1e237,'push','0x70');instruction(0x1e23f,'push','dword ptr [0x477f68]');instruction(0x1e255,'call','0xd76ce')
    instruction(0x9fcf5,'push','0x70');instruction(0x9fcfd,'push','dword ptr [0x477f68]');instruction(0x9fd13,'call','0xd76ce')
    instruction(0xbf7ce,'push','eax');instruction(0xbf7da,'push','dword ptr [0x477f68]');instruction(0xbf7e1,'call','0xd76ce')
    size_bytes=pe.get_data(0xbf7bc,12);assert size_bytes.hex()=='2403f6d81bc083e00c83c070'
    scalar=v.s.execute(size_bytes);assert not scalar['events']
    z=v.z;queries=[]
    def solve(name,condition,expected):
        solver=z.Solver();solver.set(timeout=15000);solver.add(condition);data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest();(out/(name+'-'+h+'.smt2')).write_bytes(data)
        answer=solver.check();q=dict(name=name,result=str(answer),expected=expected,SHA256=h)
        if answer==z.sat:q['model']=str(solver.model())
        if answer==z.unknown:q['reason_unknown']=solver.reason_unknown()
        queries.append(q);(out/'queries-progress.json').write_text(json.dumps(queries,indent=2));assert str(answer)==expected
    expected_size=z.If(z.Extract(1,0,z.BitVec('eax',32))==0,z.BitVecVal(0x70,32),z.BitVecVal(0x7c,32))
    solve('actual-open-size-scalar-all32bits',scalar['regs']['eax']!=expected_size,'unsat')
    solve('actual-open-size70-attainable',scalar['regs']['eax']==0x70,'sat')
    solve('actual-open-size7c-attainable',scalar['regs']['eax']==0x7c,'sat')
    base,size,qinfo,cinfo,ninfo,hinfo=z.Ints('allocation_base body_size quota_extra creator_extra name_extra handle_extra')
    prefix=qinfo+cinfo+ninfo+hinfo;request=prefix+24+size;body=base+prefix+24;busy=body+0x44
    domain=z.And(base>=0x80000000,base%8==0,base+request<=2**32,
                 z.Or(size==0x70,size==0x7c),z.Or(qinfo==0,qinfo==16),z.Or(cinfo==0,cinfo==8),z.Or(ninfo==0,ninfo==16),z.Or(hinfo==0,hinfo==16))
    solve('typed-allocation-domain',domain,'sat')
    solve('entire-request-small-and-nonzero',z.And(domain,z.Or(request<=0,request>204)),'unsat')
    solve('busy-entire-DWORD-in-request-and-body',z.And(domain,z.Not(z.And(base<=busy,busy+4<=base+request,body<=busy,busy+4<=body+size))),'unsat')
    solve('busy-DWORD-aligned',z.And(domain,busy%4!=0),'unsat')
    solve('busy-cannot-cross-page',z.And(domain,busy/4096!=(busy+3)/4096),'unsat')
    pool=z.BitVec('actual_type_pool_selector',32)
    solve('zero-selector-passes-NonPaged-argument',z.And(pool==0,z.If(pool==0,z.BitVecVal(0,32),z.BitVecVal(1,32))!=0),'unsat')
    solve('negative-offset-beyond-body',z.And(domain,body+size+4+4>base+request),'sat')
    witness=OUT/'existing-XCHG-File-type-snapshot-witness.json';w=json.loads(witness.read_text())
    assert w['candidate_name']=='File' and w['candidate_typeinfo_length_at_60']==76 and w['candidate_pool_selector_at_80']==0 and w['candidate_valid_access_at_78']==0x1f01ff
    result=dict(status='FILE_OBJECT_SOURCE_ALLOCATOR_SELECTOR_SIZE_AND_BUSY_BOUNDS_PASS_CONDITIONAL',
                source_kernel_SHA256=digest,analysis_source_SHA256=sha(Path(__file__)),snapshot_witness_SHA256=sha(witness),
                existing_site_RVA=0xaab4b,source_instruction_bindings=signatures,queries=queries,
                typed_File_pool_selector=0,argument_to_ExAllocatePoolWithTag=0,
                stream_body_bytes=112,ordinary_open_body_bytes=[112,124],maximum_request_bytes_in_bound=204,
                object_header_bytes=24,Busy_offset=68,Busy_transaction_bytes=4,
                assumed_standard_allocator_contract=['Successful NonPagedPool allocation yields ordinary resident kernel RAM, owned until free.',
                    'Subpage allocation aligned8 on32bit and permits access within the allocated request.'],
                assumptions_not_silently_discharged=['FILE_OBJECT constructed through the ordinary I/O manager paths; no fabricated undersized object.',
                    'Type metadata remains kernel-owned/valid; callers respect opaque members and keep the reference alive.',
                    'Optional-header sizes bound by the decoded allocator choices0/8/16; no address wrap.'],
                source_default_quota_charge_not_used_as_body_size=True,
                snapshot_default_nonpaged_charge=w['candidate_default_charges_at_84_88'][1],
                documentation=['https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtag','https://learn.microsoft.com/en-us/windows/win32/memory/memory-pools'],
                still_open=['Complete held-reference lifetime across caller calls/exceptions.','Exact PTE/COW/fault/entry/ordering composition and Windows native candidate tests.'],
                kernel_modified=False,new_catalog_entries=0,system_integration_admitted=False)
    (out/'contract.json').write_text(json.dumps(result,indent=2));print(result['status'],len(queries));return result


if __name__=='__main__':main()
