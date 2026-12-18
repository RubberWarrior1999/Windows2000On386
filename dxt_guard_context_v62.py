"""Contextual recognition compaction plus permanent rejection regressions."""
import struct
from pathlib import Path
from contracts_v61 import OUT,put,prove
from active_helpers_v58 import dependency,sha
from dxt_shared_v61 import candidate
import direct_386_backend as d
from components_v61 import shared_trial

def compact(iat,rva,identity):
    ptr=identity['pointer'];raw=bytes.fromhex(identity['implementation_bytes']);alt=bytes.fromhex(identity['alternative_bytes']);assert len(raw)==17 and ptr%4==0 and (ptr&4095)+17<=4096
    code=['pushfd','push eax','call anchor','anchor:pop eax','sub eax,0x12345678',f'cmp dword ptr [eax+{iat}],{ptr}','jne relay']
    for off in [0,4]:code += [f'cmp dword ptr [{ptr+off}],{int.from_bytes(raw[off:off+4],"little")}','jne relay']
    code += [f'cmp dword ptr [{ptr+8}],{int.from_bytes(raw[8:12],"little")}','je final_chunks',f'cmp dword ptr [{ptr+8}],{int.from_bytes(alt[8:12],"little")}','jne relay','final_chunks:',f'cmp dword ptr [{ptr+12}],{int.from_bytes(raw[12:16],"little")}','jne relay',f'cmp byte ptr [{ptr+16}],{raw[16]}','jne relay','pop eax','popfd','mov ecx,[esp+4]','mov eax,1','lock add dword ptr [ecx],eax','ret 4','relay:',f'mov eax,[eax+{iat}]','xchg eax,[esp]','push dword ptr [esp+4]','popfd','ret 4']
    blob=d.asm(';'.join(code),rva);anchor=next(i.address for i in d.MD.disasm(blob,rva) if i.mnemonic=='pop');assert blob.count(b'\x2d\x78\x56\x34\x12')==1
    return blob.replace(b'\x2d\x78\x56\x34\x12',b'\x2d'+struct.pack('<I',anchor))

def main():
    inv,h,im,iat,identity,old,seed=candidate();new=compact(iat,h['start'],identity);z=dependency('z3');proofs=[];values=[z.BitVec('signature_'+str(i),8) for i in range(17)];raw=bytes.fromhex(identity['implementation_bytes']);alt=bytes.fromhex(identity['alternative_bytes'])
    original=z.And(*[values[i]==raw[i] for i in range(17) if i!=9],z.Or(values[9]==0xf0,values[9]==0x90))
    def chunk(off,n):return z.Concat(*reversed(values[off:off+n])) if n>1 else values[off]
    merged=z.And(chunk(0,4)==int.from_bytes(raw[0:4],'little'),chunk(4,4)==int.from_bytes(raw[4:8],'little'),z.Or(chunk(8,4)==int.from_bytes(raw[8:12],'little'),chunk(8,4)==int.from_bytes(alt[8:12],'little')),chunk(12,4)==int.from_bytes(raw[12:16],'little'),values[16]==raw[16])
    proofs.append(prove('guard-fixed-snapshot-recognition',original!=merged,z,dict(scope='Identical accepted 17-byte signatures under a stable memory snapshot; same IAT predicate'),'unsat'))
    readable_first,readable_second,first_match=z.Bools('readable_first readable_second first_match');original_fault=z.Or(z.Not(readable_first),z.And(first_match,z.Not(readable_second)));merged_fault=z.Or(z.Not(readable_first),z.Not(readable_second))
    proofs.append(prove('guard-generic-extra-read-fault',original_fault!=merged_fault,z,dict(scope='Rejected general merge: first mismatch may avoid a faulting second read'),'sat'))
    proofs.append(prove('guard-same-readable-page',z.And(readable_first==readable_second,original_fault!=merged_fault),z,dict(scope='Constant identical permission/residency across both reads; actual DXT chunks are aligned and within one page. Does not prove temporal page-map stability'),'unsat'))
    early,late=z.BitVecs('lock_byte_early lock_byte_late',8);allowed=lambda x:z.Or(x==0xf0,x==0x90)
    proofs.append(prove('guard-concurrent-code-change',allowed(early)!=allowed(late),z,dict(scope='Counterexample if the provider changes between differently ordered reads'),'sat'))
    # Preserve earlier recognized-path rejection reasons as executable cases.
    incoming=z.BitVec('incoming_EFLAGS',32);xor_inc_flags=z.BitVecVal(2,32)
    proofs.append(prove('guard-short-constant-flags-at-memory-fault',(incoming&0x8d5)!=(xor_inc_flags&0x8d5),z,dict(scope='XOR EAX,EAX;INC EAX changes live flags before a potentially faulting target access'),'sat'))
    stack_writable=z.Bool('extra_stack_slot_writable');proofs.append(prove('guard-PUSH-immediate-extra-stack-fault',z.Not(stack_writable),z,dict(scope='PUSH immediate/POP can add a stack fault relative to MOV immediate; no residency contract assumed'),'sat'))
    cases=[]
    for n in range(16):
        for mode in ['recognized','up_signature','iat_hook','code_hook','readonly','unmapped']:
            a=shared_trial(seed,h['start'],iat,identity,n,mode);b=shared_trial(new,h['start'],iat,identity,n,mode)
            cases.append(dict(seed=n,mode=mode,passed=a==b and not a['error'] and a['CPL']==3 and a['reached_end'],reference=a,candidate=b))
    assert all(x['passed'] for x in cases)
    folder=OUT/'DXTMSFT/context-guard-v62';folder.mkdir(exist_ok=True);(folder/'conditional-candidate.bin').write_bytes(new)
    put('DXTMSFT/context-guard-v62/proofs.json',dict(image_sha256=h['image_sha256'],helper_RVA=h['start'],reference_142_sha256=sha(seed),candidate_sha256=sha(new),candidate_hex=new.hex(),reference_bytes=len(seed),candidate_bytes=len(new),proofs=proofs,component_cases=cases,component_passed=True,domain=['Stable provider bytes throughout the guard','Flat segment and ordinary code RAM','Aligned reads wholly within the same permission page','Page faults transparent and correctly restarted, or stable readable residency','Same dynamic IAT/fallback behavior; all references and exceptional observers requalified'],domain_established_in_Windows=False,integration_certificate=None,certified_bytes=0,permanent_142_seed_replaced=False,ROM_or_Unicorn_is_not_Windows_MM_certificate=True))
    print('Contextual guard',len(seed),'to',len(new),'bytes;',len(cases),'component cases; conditional only',flush=True)

if __name__=='__main__':main()
