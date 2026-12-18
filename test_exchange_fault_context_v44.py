"""Permanent regression: original UP/MP Exchange and disabled legacy selector.

Also requires the real host-Windows page regression and the SMT counterexamples,
so a future normal-ABI-only XCHG rewrite cannot silently pass this gate.
"""
import json,copy,random,struct,collections,hashlib
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_equivalent_encodings_v42 import trial
from test_user_native_atomics_v33 import ring3,STACK,GDT,TEB,PEB
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'reports/exchange-v44'

def disabled(row,base,seed):
    image=t.loaded(Path(row['path']).read_bytes(),base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    values={n:random.Random(seed+j*17).getrandbits(32) for j,n in enumerate(t.REGS)};values['esp']=STACK;flags=(0x202,0xed7,2,0x447)[seed%4]
    before=bytes(u.mem_read(base,len(image)));start=ring3(u,mapping,base+row['disabled_selector_rva'],values,flags);u.emu_start(start,base+row['original_entry_rva'],count=200)
    assert u.reg_read(UC_X86_REG_EIP)==base+row['original_entry_rva'];assert {n:u.reg_read(reg) for n,reg in t.REGS.items()}==values
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags and bytes(u.mem_read(base,len(image)))==before

def main():
    m=json.loads((R/'installer-v44/exchange-policy.json').read_text());assert m['status']=='BUILT_NOT_TESTED';counts=collections.Counter()
    smt=json.loads((O/'smt-results.json').read_text());real=json.loads((O/'native-pages-result.json').read_text());assert smt['status']==real['status']=='PASS'
    assert hashlib.sha256(Path(O/'native-pages.exe').read_bytes()).hexdigest()==real['exe_sha256']
    log=(O/'native-pages.txt').read_text();assert 'END FAILURES=0' in log
    # Freeze expected real-machine counterexamples, including the new fault
    # after a successful exchange when EDX is restored from argument storage.
    assert log.count('ARGUMENT_PAGE_REMOVED_DURING_WRITE_FAULT_RETRY EVENTS=2')==2
    assert 'PC_OFFSET=16 CODE=c0000005 ACCESS=0 EAX=11223344 EDX=11223344' in log
    for row in m['modules']:
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);assert p.OPTIONAL_HEADER.AddressOfEntryPoint==row['original_entry_rva'];assert int.from_bytes(p.get_data(row['state_rva'],4),'little')==1
        for base in (row['original_base'],0x52000000):
            for seed in range(8):disabled(row,base,seed);counts['retained_selector_cannot_reenable_XCHG']+=1
        update=copy.deepcopy(row['updates'][0]);pristine=d.pefile.PE(row['source'])
        update['old_native_bytes']=pristine.get_data(update['rva'],19).hex();update['new_native_bytes']=p.get_data(update['rva'],19).hex()
        assert update['old_native_bytes']==update['original_bytes']
        for seed in range(16):
            for nonflat in (False,True):
                for offset in (0x140,0xffc,0xffd,0xffe,0xfff):
                    for case in ('normal','unmapped','readonly','second_readonly','cow','second_cow'):
                        old=trial(row,update,row['original_base'],seed,False,case,offset,nonflat)
                        final=trial(row,update,row['original_base'],seed,True,case,offset,nonflat)
                        assert old==final,(hex(row['selected'][0]['rva']),case,offset,seed)
                        counts['original_full_GPR_flags_segment_fault_PC_COW_retry']+=1
        # Loader-selected UP prefix is another independent original route.
        for seed in range(16):
            assert trial(row,update,row['original_base'],seed,False,up=True)==trial(row,update,row['original_base'],seed,True,up=True)
            counts['original_UP_loader_prefix']+=1
        print('Original Exchange variant PASS',hex(bytes.fromhex(update['original_bytes'])[10]),flush=True)
    report=dict(status='PASS',counts=dict(counts),model_cases=sum(counts.values()),real_host_page_cases=real['cases'],real_host_exception_frames=real['captured_exceptions'],
        SMT_queries=len(smt['queries']),all_GPRs_flags_segments_original_memory_fault_PC_preserved=True,
        real_host_WOW64_not_guest=True,old_generic_XCHG_context_counterexample_is_mandatory=True,EDX_argument_reread_counterexample_is_mandatory=True,
        old_auxiliaries_not_removed=True,selector_compaction_not_changed=True,Windows2000_guest_stability_not_claimed=True)
    (O/'regression.json').write_text(json.dumps(report,indent=2)+'\n');m['status']='OFFLINE_TESTED';m['regression']=str(O/'regression.json');(R/'installer-v44/exchange-policy.json').write_text(json.dumps(m,indent=2)+'\n');print('EXCHANGE REGRESSION PASS',report['model_cases'],flush=True)

if __name__=='__main__':main()
