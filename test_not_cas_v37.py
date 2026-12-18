"""Review shared-word complement versus complementing a separate mask.

Actual NTKRNLMP bytes are the native-x86 reference. ISA-only race fixtures
show why a reread cannot recover the old DWORD after LOCK NOT. No PE emitted.
"""
import ast,json
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_native_atomic_families_v33 import operation
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/bit-cas-v37';A=json.loads((O/'audit.json').read_text())
CODE=0x54000000;DATA=0x45000140;S=0x73008000
ROW=next(x for x in A['all_reviews'] if x['module']=='ntkrnlmp.exe' and x['cas_rva']==0x55af1)
RAW=Path(ROW['source']).read_bytes();assert d.sha(RAW)==ROW['sha256'];P=d.pefile.PE(data=RAW);BASE=P.OPTIONAL_HEADER.ImageBase
TARGET=0x487218


def mask_reference(old,mask):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);image=t.loaded(RAW,BASE)
    mapping(BASE,len(image));u.mem_write(BASE,image)
    mapping(S-4096,8192);mapping(DATA,4096);t.put(u,DATA+0x48,mask);t.put(u,TARGET,old)
    for n,r in t.REGS.items():u.reg_write(r,0x12345678)
    u.reg_write(UC_X86_REG_EBP,S);u.reg_write(UC_X86_REG_ESP,S-0x100)
    u.reg_write(UC_X86_REG_EAX,old);u.reg_write(UC_X86_REG_ESI,DATA);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    u.emu_start(BASE+0x55ad9,BASE+0x55afa,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==BASE+0x55afa
    assert t.get(u,TARGET)==old&~mask&0xffffffff
    return t.get(u,TARGET)


def not_fixture(old,replacement=None):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for at,n in ((CODE,4096),(DATA,4096),(STACK-4096,8192),(TEB,4096),(PEB,4096)):mapping(at,n)
    t.put(u,DATA,old)
    text='lock not dword ptr [esi]'
    if replacement is not None:text+='; mov eax,[esi]; not eax'
    code=d.asm(text,CODE);u.mem_write(CODE,code)
    values={n:0x12345678 for n in t.REGS};values.update(esi=DATA,esp=STACK,ebp=STACK+0x100)
    injected=[]
    def hook(cpu,pc,size,_):
        if replacement is not None and pc==CODE+3 and not injected:
            t.put(cpu,DATA,replacement);injected.append(pc)
    # F0 F7 /2 is three bytes for [ESI]. Check instead of guessing an offset.
    first=next(d.MD.disasm(code,CODE));assert first.size==3
    u.hook_add(UC_HOOK_CODE,hook);begin=ring3(u,mapping,CODE,values,0xed7)
    u.emu_start(begin,CODE+len(code),count=100)
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if replacement is None:
        assert u.reg_read(UC_X86_REG_EFLAGS)==0xed7
        assert t.get(u,DATA)==(~old)&0xffffffff
    else:
        assert injected and t.get(u,DATA)==replacement
        assert u.reg_read(UC_X86_REG_EAX)==(~replacement)&0xffffffff
    return dict(memory=t.get(u,DATA),eax=u.reg_read(UC_X86_REG_EAX),flags=u.reg_read(UC_X86_REG_EFLAGS),code=code.hex())


def main():
    candidates=[];not_windows=[]
    for row in A['all_reviews']:
        a=row['analysis'];s=a.get('expected');v=a.get('desired')
        if s and v:
            expected=ast.literal_eval(s);desired=ast.literal_eval(v)
            if desired==('not',expected) or desired==('xor',expected,('const',0xffffffff)):
                candidates.append(dict(module=row['module'],sha256=row['sha256'],cas_rva=row['cas_rva'],domain=row['domain']))
        instructions=[q for q in row['instructions'] if q['rva']<row['cas_rva'] and q['asm'].startswith('not ')]
        if instructions:not_windows.append(dict(module=row['module'],sha256=row['sha256'],cas_rva=row['cas_rva'],instructions=instructions,expected=s,desired=v))
    assert not candidates
    cases=0;counterexamples=[]
    for old in (0,1,0x12345678,0x80000000,0xffffffff):
        for mask in (0,1,8,0x80000000,0xffffffff):
            reference=mask_reference(old,mask);blind=not_fixture(old)
            if reference!=blind['memory'] and len(counterexamples)<4:
                counterexamples.append(dict(old=old,mask=mask,original_and_not_mask=reference,blind_not_target=blind['memory']))
            cases+=1
    for old in (0,1,8,0x12345678,0x7fffffff,0x80000000,0xffffffff):
        for flags in (0x202,0xed7):operation('not',old,flags);cases+=1
    races=[]
    for old in (0x12345678,0x80000000,0xffffffff):
        actual=not_fixture(old,0xaabbccdd)
        assert actual['eax']!=old
        races.append(dict(old_before_atomic=old,intervening_store=0xaabbccdd,incorrect_reread_reconstruction=actual['eax']));cases+=1
    report=dict(status='REVIEWED_NO_PROVED_LOCK_NOT_LOOP',cas_windows_reviewed=len(A['all_reviews']),
        direct_windows=A['native_retry_windows'],imported_retry_sites=A['imported_cas_sites_with_nearby_retry_windows'],
        desired_not_old_candidates=candidates,windows_containing_not=not_windows,
        actual_pe_mask_counterexample=dict(module='ntkrnlmp.exe',sha256=ROW['sha256'],rva=0x55af1,
            mask_not_instruction_rva=0x55adf,operation='old AND NOT separate_mask; NOT ECX complements the mask, not the shared word',cases=counterexamples),
        cases=cases,lock_not_cpl3_and_unchanged_flags_verified=True,reread_race_counterexamples=races,
        limits=['Search bounded by the inherited catalog and 512-backward/96-forward or imported-call windows',
                'Complex Boolean rewrites or masks whose definitions are outside the window remain unresolved',
                'No real-386 timing or live paging test','No old-value return is supplied by LOCK NOT; no racing reread is an acceptable replacement'],
        vm_modified=False,iso_modified=False,installed_binaries_modified=False,new_sites_applied=0)
    (O/'not-review-and-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],windows=report['cas_windows_reviewed'],cases=cases,NOT_candidates=0),indent=2),flush=True)


if __name__=='__main__':main()
