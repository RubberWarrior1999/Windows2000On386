"""Observed hot caller: exact-size native proposal, with per-memory-point checks."""
import hashlib,json,struct
from perf_storage_v59 import R,OUT as STORE,sha
from perf_storage_objects_v59 import Memory
from owned_transition_v60 import OwnedMemory
from portable_arithmetic_proofs_v56 import dependency
from atomic_contracts_v60 import flags
from prove_hot_perf_v64 import prove
OUT=R/'reports/performance-v64'

def main():
    z=dependency('z3');pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    source=OUT/'callers/crypt32.dll';pe=pefile.PE(str(source));at=0xd56a;old=pe.get_data(at,6);new=bytes.fromhex('8d4e0cf0ff01');assert old.hex()=='8d460c50ffd7' and len(new)==len(old)
    assert pe.get_data(at+6,7).hex()=='8b4614f6400c04'
    imports=[dict(module=d.dll.decode(),name=i.name.decode() if i.name else None,IAT_RVA=i.address-pe.OPTIONAL_HEADER.ImageBase) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.address-pe.OPTIONAL_HEADER.ImageBase==0x1210];assert imports[0]['name']=='InterlockedIncrement'
    relocated=[x.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for x in b.entries if x.type and at<=x.rva<at+6];assert not relocated
    initial={r:z.BitVec('crypt_initial_'+r,32) for r in ['eax','ecx','edx','ebx','esp','ebp','esi','edi']};m=z.BitVec('crypt_old_count',32);one=z.BitVecVal(1,32);preCF=z.Bool('crypt_entry_CF');datum=z.BitVec('crypt_field_14',32);testbyte=z.BitVec('crypt_data_byte',8)
    a=dict(initial);b=dict(initial);a.update(eax=m+1,ecx=initial['esi']+12);b.update(ecx=initial['esi']+12)
    fa=flags(z,m,one);fb=flags(z,m,one);fb['CF']=preCF;queries=[]
    queries.append(prove('CRYPT_count_update_all_bits',[m+one!=m+one],'unsat','Same abstract 32-bit linearized update; hardware memory/exception contract is not supplied by this value identity.'))
    queries.append(prove('CRYPT_CF_difference_before_TEST',[fa['CF']!=fb['CF']],'sat','CF is not claimed equal before the known following TEST.'))
    queries.append(prove('CRYPT_first_read_EA_independent_of_old_EAX',[a['esi']+20!=b['esi']+20],'unsat','First MOV reads [ESI+14]; neither differing EAX nor CF determines its address.'))
    queries.append(prove('regression_different_EAX_must_not_change_memory_EA',[a['eax']!=b['eax']],'sat','A following read through EAX would require a different proof and cannot be silently accepted.'))
    a['eax']=datum;b['eax']=datum
    queries.append(prove('CRYPT_second_read_EA_after_MOV',[a['eax']+12!=b['eax']+12],'unsat','MOV has converged EAX before the TEST byte read.'))
    # TEST reads the same byte on both sides, kills CF/OF, and leaves AF undefined.
    v=testbyte&4;common=dict(CF=z.BoolVal(False),OF=z.BoolVal(False),ZF=v==0,SF=z.Extract(7,7,v)==1,PF=z.Extract(2,2,testbyte)==0)
    fa.update(common);fb.update(common)
    queries.append(prove('CRYPT_full_GPR_and_defined_flags_after_TEST',[z.Or(*[a[r]!=b[r] for r in a],*[fa[f]!=fb[f] for f in common])],'unsat','All eight full registers and defined flags at the original branch; AF is undefined after TEST. Stack argument/return shadows and asynchronous exception consumers remain separate contracts.'))
    folder=OUT/'profile-workload-r2';result=json.loads((folder/'result.json').read_text());ram=(folder/'guest-ram.bin').read_bytes();pf=(STORE/'windows/v64-profile-b2/PAGEFILE.raw').read_bytes();root=int(result['CR3'],16);kernel=Memory(ram,root)
    proc=next(p for p in result['processes'] if p['name'].lower()=='services.exe');ep=int(proc['eprocess'],16);mem=OwnedMemory(ram,kernel.d(ep+0x18),pf,root,eprocess=ep)
    target=mem.d(0x7c741210);assert target==0x7c57b5c0
    live=mem.read(0x7c740000+at,13);assert live==old+pe.get_data(at+6,7)
    callers=json.loads((OUT/'callers/result.json').read_text())['rows'];frequency=sum(r['hits'] for r in callers if r.get('module',{}).get('name')=='crypt32.dll' and r.get('return_RVA')==at+6 and r['kind']==1)
    record=dict(source=str(source),source_SHA256=sha(source),RVA=at,old=old.hex(),new=new.hex(),new_assembly=[i.mnemonic+' '+i.op_str for i in md.disasm(new,at)],bytes_before=6,bytes_after=6,following_addresses_preserved=True,no_NOP=True,imports=imports,live_IAT_target=target,current_live_window_matches=True,relocations_in_window=relocated,observed_UD_deliveries_at_callers=frequency,proposed_native_RMW='LOCK INC dword [ECX]',CF_dead_only_after_following_TEST=True,preconditions=['IAT register EDI still denotes the original InterlockedIncrement','ordinary aligned user RAM and original linearized RMW contract','discarded user-stack call shadows have no consumers','exception handlers do not consume differing temporary EAX/CF before the retry-safe common reads'],queries=queries,normal_value_and_address_proofs_only=True,all_reachable_entries_closed=False,stack_liveness_closed=False,COW_permissions_fault_and_code_observers_closed=False,local_Ring3_cycles_measured=None,Windows_AB_pass=False,integration_approved=False,production_promoted=False)
    path=OUT/'CRYPT32-native-increment.json';assert not path.exists();path.write_text(json.dumps(record,indent=2));print('CRYPT32_NATIVE6',hex(at),frequency,'observed #UD; contracts open')
if __name__=='__main__':main()
