"""A five-byte contextual exchange proposal, with explicit EDX/fault obligations."""
import hashlib,json
from investigate_boot_v58 import OUT
from recover_windows_v57x import O
from portable_arithmetic_proofs_v56 import dependency
def main():
    z=dependency('z3');cs=dependency('capstone');pe=dependency('pefile').PE(str(O/'kernel-source.exe'));md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    code=bytes.fromhex('92870139c0');decoded=list(md.disasm(code,0));assert [i.mnemonic for i in decoded]==['xchg','xchg','cmp'] and set(decoded[0].op_str.split(', '))=={'eax','edx'} and decoded[1].op_str=='dword ptr [ecx], eax' and decoded[2].op_str=='eax, eax'
    a,d,m,F=z.BitVecs('entry_EAX entry_EDX memory entry_EFLAGS',32);unchanged={r:z.BitVec('entry_'+r,32) for r in ['EBX','ECX','EBP','ESP','ESI','EDI']};unchanged['EFLAGS']=(F&z.BitVecVal(0xfffff72a,32))|z.BitVecVal(0x44,32)
    original=dict(unchanged,EAX=m,EDX=d,memory=d);alternative=dict(unchanged,EAX=m,EDX=a,memory=d);proofs=[];root=OUT/'atomics/native-XCHG';root.mkdir(exist_ok=True)
    for name,pre,keys,expected in [('five-byte-full-registers',z.BoolVal(True),list(original),z.sat),('five-byte-EDX-dead',z.BoolVal(True),[k for k in original if k!='EDX'],z.unsat),('five-byte-EAX-equals-EDX',a==d,list(original),z.unsat)]:
        s=z.Solver();s.add(pre,z.Or(*[original[k]!=alternative[k] for k in keys]));r=s.check();assert r==expected;q=s.to_smt2();(root/(name+'.smt2')).write_text(q);proofs.append(dict(name=name,result=str(r),witness=str(s.model()) if r==z.sat else None,query_sha256=hashlib.sha256(q.encode()).hexdigest(),scope='Successful abstract endpoint; other GPR unchanged and arithmetic flags exactly 0x44 under mask 0x8d5. Not an exception/atomicity/entry certificate.'))
    records=json.loads((root/'comparison.json').read_text());rows=[]
    for site in records['sites']:
        start=site['site_RVA']+5;ins=list(md.disasm(pe.get_data(start,64),start));trace=[];kill=None;memory_before_kill=False
        for i in ins[:12]:
            rr,ww=i.regs_access();reads={i.reg_name(r) for r in rr};writes={i.reg_name(r) for r in ww};trace.append(dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str))
            if any(o.type==cs.x86.X86_OP_MEM for o in i.operands) or i.mnemonic in ['push','pop','pushal','popal','pushfd','popfd','enter','leave','call','ret','iret','xlatb']:memory_before_kill=True
            self_zero=i.mnemonic in ['xor','sub'] and i.op_str=='edx, edx'
            if reads&{'edx','dx','dl','dh'} and not self_zero:break
            if 'edx' in writes:kill=i.address;break
            if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_RET) or i.mnemonic in ['int','iret']:break
        rows.append(dict(site_RVA=site['site_RVA'],helper_RVA=site['helper_RVA'],linear_full_EDX_overwrite_before_read=kill,memory_observer_before_overwrite=memory_before_kill,trace=trace,all_CFG_entries_proved=False,integration_approved=False))
    report=dict(status='CONTEXTUAL_FIVE_BYTE_PROPOSAL_NOT_APPROVED',source_SHA256=records['source_SHA256'],candidate_bytes=code.hex(),size=5,original_window_bytes=5,proofs=proofs,sites=rows,linear_overwrite_candidates=sum(x['linear_full_EDX_overwrite_before_read'] is not None for x in rows),normal_contracts=['EDX dead at all relevant exits','Alternatively entry EAX equals EDX on every reachable entry'],fault_obligation='Before memory XCHG, EAX and EDX are swapped. A dead-register proof at normal exit does not erase either value from a fault context. Exact EAX=EDX avoids that initial swap difference, but still requires whole memory/exception/code-observer closure.',preserves_each_original_instruction_boundary=False,strict_approved=False,cycles_measured=None,certified_bytes=0,reused_bytes=0)
    (root/'five-byte-contextual.json').write_text(json.dumps(report,indent=2));print('FIVE BYTE LINEAR CANDIDATES',report['linear_overwrite_candidates'],'APPROVED 0',flush=True)
if __name__=='__main__':main()
