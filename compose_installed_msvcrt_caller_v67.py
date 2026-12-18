"""Check the real caller's overwrite of former mapper spill bytes; no VM changes."""
import hashlib
import json
from pathlib import Path
import validate_compact_v56 as v
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,admit,sha


def main():
    out=OUT/'installed-msvcrt-caller-stack-composition';assert not out.exists();admit(2<<20);out.mkdir()
    (out/'analysis-source.py').write_bytes(Path(__file__).read_bytes())
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();assert digest=='0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    pe=v.f.d.pefile.PE(data=raw);todo=[0x1f87];nodes={}
    while todo:
        pc=todo.pop()
        if pc in nodes:continue
        assert 0x1f87<=pc<=0x1ff5 or 0x120f5<=pc<=0x1212b
        i=next(v.f.d.MD.disasm(pe.get_data(pc,15),pc));nodes[pc]=i
        if i.mnemonic=='ret':continue
        if i.mnemonic.startswith('j'):
            assert i.mnemonic in ['je','jne','jmp'];todo.append(int(i.op_str,16))
            if i.mnemonic=='jmp':continue
        todo.append(pc+i.size)
    pushes=[(pc,i.op_str) for pc,i in sorted(nodes.items()) if i.mnemonic=='push']
    assert pushes==[(0x1f87,'ebx'),(0x1f8e,'esi')]
    assert not any(i.mnemonic=='call' for i in nodes.values())
    # The load and pushes occur on the straight-line entry before the first branch.
    assert pe.get_data(0x1f87,8).hex()=='538b5c240833c056'
    assert pe.get_data(0x1f01,6).hex()=='56e880000000'
    proof_path=OUT/'installed-msvcrt-adaptation-contract/contract.json';proof=json.loads(proof_path.read_text())
    assert proof['adaptation']['all_256_GPR_bits_equal'] and proof['adaptation']['five_defined_arithmetic_flags_equal']
    assert pe.get_data(0x1ef0,9).hex()=='8bf08b450cf7d023f0'
    z=v.z;bv=lambda n:z.BitVecVal(n&0xffffffff,32);sp,at=z.BitVecs('first_helper_entry_SP arbitrary_byte_address',32)
    initial=z.Array('initial_memory',z.BitVecSort(32),z.BitVecSort(8));old=initial
    def write_word(mem,address,value):
        for k in range(4):mem=z.Store(mem,address+bv(k),z.Extract(k*8+7,k*8,value))
        return mem
    for n,name in [(4,'EBX'),(8,'EBP'),(12,'EDI'),(16,'ESI')]:old=write_word(old,sp-bv(n),z.BitVec('input_'+name,32))
    new=initial
    for n,value in [(4,bv(0x78001f07)),(8,z.BitVec('equal_input_EBX',32)),(12,z.BitVec('equal_merged_control_ESI',32))]:
        old=write_word(old,sp-bv(n),value);new=write_word(new,sp-bv(n),value)
    domain=z.And(z.UGE(sp,bv(16)),z.ULE(sp,bv(0xfffffff8)),sp&bv(3)==0)
    residual=z.And(z.UGE(at,sp-bv(16)),z.ULT(at,sp-bv(12)))
    queries=[]
    for name,condition,expected in [
        ('valid-frame-domain',domain,'sat'),
        ('all-memory-equal-outside-one-dead-DWORD',z.And(domain,z.Not(residual),z.Select(old,at)!=z.Select(new,at)),'unsat'),
        ('negative-whole-memory-equality-residual-can-differ',z.And(domain,residual,z.Select(old,at)!=z.Select(new,at)),'sat')]:
        solver=z.Solver();solver.set(timeout=15000);solver.add(condition);data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest();(out/(name+'-'+h+'.smt2')).write_bytes(data)
        answer=solver.check();q=dict(name=name,result=str(answer),expected=expected,SHA256=h)
        if answer==z.sat:q['model']=str(solver.model())
        if answer==z.unknown:q['reason_unknown']=solver.reason_unknown()
        queries.append(q);(out/'queries-progress.json').write_text(json.dumps(queries,indent=2));assert str(answer)==expected
    result=dict(status='CALLER_OVERWRITES12_OF16_SPILL_BYTES_ONE_DEAD_DWORD_REMAINS_NOT_FULL_MEMORY_EQUALITY',
                installed_source_SHA256=digest,analysis_source_SHA256=sha(Path(__file__)),full_GPR_flags_proof_SHA256=sha(proof_path),
                reverse_helper_instructions=len(nodes),reverse_helper_stack_pushes=pushes,
                mandatory_overwrites_relative_to_first_helper_SP=[dict(RVA=0x1f02,offset=-4,bytes=4,kind='reverse CALL return address'),dict(RVA=0x1f87,offset=-8,bytes=4,kind='reverse saved EBX'),dict(RVA=0x1f8e,offset=-12,bytes=4,kind='reverse saved ESI')],
                residual_private_bytes=[-16,-12],residual_original_value='Input ESI to first helper',
                queries=queries,whole_memory_equality_claimed=False,
                private_unobserved_writable_stack_precondition_still_required=True,
                public_API_entry_domain='Exports _controlfp and _control87, normal direct calls/returns, immutable module during each epoch; no arbitrary internal-PC invocation.',
                external_PDB_note='No embedded FPO table. Old external symbols have not been tested; original internal addresses/TF trace are not required by Performance.',
                Windows_runtime_claims_added=False,binary_modified=False,system_integration_admitted=False)
    (out/'composition.json').write_text(json.dumps(result,indent=2));print(result['status']);return result


if __name__=='__main__':main()
