"""Rebase only the two v57 arithmetic windows onto the Explorer baseline."""
import hashlib,json,struct
from pathlib import Path
from recover_windows_v57x import R,O
from portable_arithmetic_proofs_v56 import dependency
from inspect_constant_sites_v56 import rooted_index
from entry_closure_v57 import reference_closure
from combined_synthesis_v57x import decoded,g
from proof_cache_v57x import prove

def main():
    out=O/'arithmetic-AB/components';out.mkdir(parents=True,exist_ok=False)
    source=R/'installer-v44/user/eedd747a70c0a509-kernel32.dll';raw=source.read_bytes();digest=hashlib.sha256(raw).hexdigest()
    assert digest=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    pe=dependency('pefile');cs=dependency('capstone');z=dependency('z3');q=pe.PE(data=raw)
    graph,bad,metadata,unknown,roots,relocs=rooted_index(q,digest)
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;modified=bytearray(raw);rows=[];allowed=set()
    for divisor,start,at,oldhex,newhex,prefix in [
      (10,0x4d910,0x4d922,'8bd06bd2f603da4883f808','29da8d1c1383e80183f808','6a0a8bc333d259f7f1b9d90500003bc67453'),
      (100,0x4d896,0x4d8a6,'8bc86bc99c03d983f803','89d129d98d5a0083f803','6a6433d2ab8bc359f7f133f63bc6746a')]:
        old=bytes.fromhex(oldhex);new=bytes.fromhex(newhex);assert len(old)==len(new)
        assert q.get_data(at,len(old))==old and q.get_data(start,at-start)==bytes.fromhex(prefix)
        assert not any(at<=r<at+len(old) for r in relocs)
        lo=0x4d866 if divisor==100 else start;hi=0x4da5e if divisor==100 else at+len(old)
        owned={pc:next(md.disasm(q.get_data(pc,n),pc)) for pc,(n,op,args) in graph.items() if lo<=pc<hi}
        assert start in owned and at in owned and not set(owned)&bad
        closure=reference_closure(q,raw,graph,owned,{pc for pc in owned if lo<pc<at+len(old)})
        alias=None
        if divisor==100:
            assert q.get_data(0x4d866,6).hex()=='558bec83ec20' and q.get_data(0x4d87f,3).hex()=='575653'
            assert q.get_data(0x4d890,6).hex()=='33c08d7df4ab'
            ebp=z.BitVec('ab_frame',32)
            alias=prove(z,z.Or(ebp-48==ebp-8,ebp-48==ebp-16),dict(project='win2000-v57x-AB',source_sha256=digest,kind='saved-divisor-nonalias',segment_contract='Win32 flat DS/ES/SS ABI'))
            assert alias['accepted_as_equivalence']
        initial={r:z.BitVec('ab_entry_'+r,32) for r in g.GPRS};a=decoded(old,initial,z,cs);b=decoded(new,initial,z,cs)
        difference=z.Or(*([a['regs'][r]!=b['regs'][r] for r in g.GPRS]+[a['flags'][f]!=b['flags'][f] for f in a['flags']]))
        proof=prove(z,difference,dict(project='win2000-v57x-AB',source_sha256=digest,RVA=at,old=oldhex,new=newhex,mode=32,
          observables='all eight GPR and six arithmetic flags at window exit',exception_contract='original DIV unchanged; replacement has no data memory operands'),
          precondition=initial['ebx']==divisor*initial['eax']+initial['edx'])
        assert proof['accepted_as_equivalence']
        off=q.get_offset_from_rva(at);modified[off:off+len(old)]=new;allowed.update(range(off,off+len(old)))
        rows.append(dict(divisor=divisor,RVA=at,file_offset=off,old=oldhex,new=newhex,proof=proof,context_prefix=prefix,closure=closure,alias=alias))
    p=pe.PE(data=bytes(modified));off=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',modified,off,p.generate_checksum());allowed.update(range(off,off+4))
    changed={i for i,(a,b) in enumerate(zip(raw,modified)) if a!=b};assert changed<=allowed and len(raw)==len(modified)
    assert pe.PE(data=bytes(modified)).verify_checksum();(out/'kernel32.dll').write_bytes(modified)
    result=dict(status='REBASED_FOR_ISOLATED_AB_ONLY',source=str(source),source_sha256=digest,sha256=hashlib.sha256(modified).hexdigest(),
      changes=rows,changed_file_offsets=sorted(changed),only_arithmetic_windows_and_PE_checksum_changed=True,
      original_v44_interlocked_routing_retained=True,no_graphics_changes=True,source_diagnostic_preserved=True,
      precondition_scope='Compiler-declared/direct/export/raw-pointer entries and standard Win32 flat-segment ABI; arbitrary EIP edits and self-modifying code not certified',
      production_promoted=False,Windows_AB_pending=True)
    (out/'manifest.json').write_text(json.dumps(result,indent=2));print('REBASED',result['sha256'],flush=True)

if __name__=='__main__':main()
