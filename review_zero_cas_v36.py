"""Concrete counterexamples, using exact PE instructions, to blind zero-XCHG.

Rejecting an unsafe replacement is intentional. A future narrower rewrite
requires a new proof; this script does not patch any source or media image.
"""
import json
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/zero-cas-v36';M=json.loads((O/'discovery.json').read_text())
S=0x73008000;TARGET=0x45001000;HELPER=0x62000000


def run(module,rva,exchange):
    row=next(x for x in M['candidates'] if x['module']==module and x['rva']==rva)
    raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256']
    p=d.pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;image=t.loaded(raw,base)
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(S-4096,8192);mapping(TARGET,4096)
    kr=(R/'installer-v34/user/kernel32.dll').read_bytes();ki=t.loaded(kr,0x7c570000)
    mapping(0x7c570000,len(ki));u.mem_write(0x7c570000,ki)
    mapping(HELPER,4096)
    helper=d.asm('mov ecx,[esp+4]; mov edx,[esp+8]; mov eax,edx; xchg dword ptr [ecx],eax; ret 12',HELPER)
    u.mem_write(HELPER,helper)
    call=next(x for x in row['context'] if x['rva']==rva);ins=next(d.MD.disasm(bytes.fromhex(call['bytes']),rva))
    iat=ins.operands[0].mem.disp&0xffffffff
    t.put(u,iat,HELPER if exchange else 0x7c57b5fc)
    for reg in t.REGS.values():u.reg_write(reg,0x12345678)
    u.reg_write(UC_X86_REG_ESP,S);u.reg_write(UC_X86_REG_EBP,S+0x100);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    injected=[];finished=[]
    if module=='msafd.dll':
        start=0x31db;ends=(0x3148,0x31ef);t.put(u,TARGET,2);u.reg_write(UC_X86_REG_ESI,TARGET)
    else:
        assert module=='mswsock.dll'
        start=0x9d5c;ends=(0x9d84,0x9da3);t.put(u,TARGET,0x1001)
        t.put(u,base+0xda84,TARGET);t.put(u,S+0x108,0x1001)
        u.reg_write(UC_X86_REG_EDI,0)
    def hook(cpu,pc,size,_):
        if pc in {base+x for x in ends} or module=='mswsock.dll' and pc==base+start and injected:
            finished.append(pc-base);cpu.emu_stop();return
        if module=='mswsock.dll' and pc==base+0x9d74 and not injected:
            # Another thread replaces this bucket AFTER the key check. CAS
            # rejects the replacement; unconditional XCHG would erase it.
            t.put(cpu,TARGET,0x2001);injected.append(pc-base)
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+start,base+len(image),count=200)
    assert finished
    result=dict(destination_rva=finished[0],registers={n:u.reg_read(r) for n,r in t.REGS.items()},eflags=u.reg_read(UC_X86_REG_EFLAGS),target_value=t.get(u,TARGET))
    return result,dict(module=module,source=row['source'],sha256=row['sha256'],call_rva=rva,start_rva=start,
                       exact_call_bytes=call['bytes'],candidate_helper_bytes=helper.hex(),interleaving_rvas=injected)


def esent():
    row=M['inline_symbolic_zero'][0];assert row['module']=='esent.dll' and row['cmp_rva']==0xcb09
    raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
    base=p.OPTIONAL_HEADER.ImageBase;image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(S-4096,8192);mapping(TARGET,4096)
    u.reg_write(UC_X86_REG_EBP,S);u.reg_write(UC_X86_REG_ESP,S-0x100)
    u.reg_write(UC_X86_REG_EDX,0xffff);u.reg_write(UC_X86_REG_ESI,0x1234)
    t.put(u,S-12,TARGET);t.put(u,TARGET,0x1234)
    u.emu_start(base+0xcae4,base+0xcb09,count=30)
    assert u.reg_read(UC_X86_REG_EIP)==base+0xcb09
    assert u.reg_read(UC_X86_REG_EDX)==0xffff0000
    return dict(module='esent.dll',source=row['source'],sha256=row['sha256'],cmp_rva=0xcb09,
                start_rva=0xcae4,initial_dx=0xffff,actual_desired_edx=0xffff0000,
                conclusion='Writing a zero low WORD plus a nonzero high WORD does not construct a zero DWORD')


def main():
    examples=[]
    for module,rva in (('msafd.dll',0x31e0),('mswsock.dll',0x9d78)):
        original,meta=run(module,rva,False);candidate,_=run(module,rva,True)
        assert original['target_value']!=candidate['target_value']
        assert {k:v for k,v in original.items() if k!='target_value'}=={k:v for k,v in candidate.items() if k!='target_value'}
        examples.append(dict(**meta,original=original,blind_xchg=candidate,conclusion='Not equivalent: candidate clears a value that the original conditional operation preserves'))
    reasons={('acpi.sys',0x576f):'CAS(0,0) reads a state while traversing different list entries; it must not clear a nonzero state',
             ('acpi.sys',0x59a8):'CAS(0,0) queries different objects in a traversal; backward edge is not an exchange retry',
             ('acpi.sys',0x95c7):'Desired value is 0 or 0x80000000 on different paths; loop also performs calls and side effects',
             ('msafd.dll',0x31e0):'Wait/retry until state equals 1; preserving other states is required',
             ('mswsock.dll',0x9d78):'Bucket identity is revalidated after CAS failure; must not erase a replacement entry'}
    reviews=[]
    for row in M['candidates']:
        reason=reasons.get((row['module'],row['rva']),'Zero desired alone is conditional CAS, not a proved unconditional exchange retry')
        reviews.append(dict(module=row['module'],sha256=row['sha256'],rva=row['rva'],mode=row['mode'],
                            applied=False,reason=reason,nearby_retry_edges=len(row['retry_windows'])))
    report=dict(status='REVIEWED_NO_NEW_SAFE_ZERO_EXCHANGE',imported_calls_reviewed=sum(M['calls_reviewed'].values()),
                zero_desired_candidates=len(reviews),reviews=reviews,actual_pe_counterexamples=examples,
                partial_word_counterexample=esent(),new_sites_applied=0,
                constraints=['Preserve conditional predicates and retry side effects','Preserve full old-value results and every live register/flag',
                             'No load after XCHG to reconstruct an old value','Unconditional pure CAS retry loops remain valid native-XCHG targets'],
                limitations=M['limitations'],vm_modified=False,iso_modified=False)
    (O/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS: two actual-PE XCHG counterexamples and ESENT partial-WORD counterexample; no blind patches',flush=True)


if __name__=='__main__':main()
