"""Revalidate exact source bytes and review zero-desired CAS opportunities.

This is candidate discovery, not permission to replace conditional removals.
The local basic-block constant pass deliberately forgets values at branches
and calls. It cannot prove every reaching definition or indirect call target.
"""
import collections,json
from pathlib import Path
import direct_386_backend as d
from capstone.x86_const import *

R=d.R;O=R/'reports/zero-cas-v36'


def desired_constant(context,call_rva,user):
    regs={};stack=[];evidence=[]
    for q in context:
        if q['rva']>=call_rva:break
        items=list(d.MD.disasm(bytes.fromhex(q['bytes']),q['rva']))
        if len(items)!=1 or items[0].size!=len(bytes.fromhex(q['bytes'])):
            regs={};stack=[];continue
        i=items[0];ops=i.operands
        if i.mnemonic.startswith('j') or i.mnemonic in ('call','ret','retf','int3'):
            regs={};stack=[];evidence=[];continue
        # Invalidate implicit output registers as well (DIV, CDQ, XCHG's
        # second register, string operations). The explicit first destination
        # is handled below so MOV reg,reg can still read the incoming value.
        first=i.reg_name(ops[0].reg) if ops and ops[0].type==X86_OP_REG else ''
        try:written=i.regs_access()[1]
        except Exception:written=[]
        aliases={'ax':'eax','al':'eax','ah':'eax','bx':'ebx','bl':'ebx','bh':'ebx','cx':'ecx','cl':'ecx','ch':'ecx','dx':'edx','dl':'edx','dh':'edx','si':'esi','di':'edi','bp':'ebp','sp':'esp'}
        for reg in written:
            name=i.reg_name(reg);full=aliases.get(name,name)
            if full in ('eax','ebx','ecx','edx','esi','edi','ebp') and full!=aliases.get(first,first):regs[full]=None
        def val(o):
            if o.type==X86_OP_IMM:return o.imm&0xffffffff
            if o.type==X86_OP_REG:return regs.get(i.reg_name(o.reg))
            return None
        if i.mnemonic=='push':stack.append(val(ops[0]));evidence.append(q);continue
        if i.mnemonic=='pop':
            if ops[0].type==X86_OP_REG:regs[i.reg_name(ops[0].reg)]=stack.pop() if stack else None
            continue
        # Full-width only. Partial writes never prove a full zero DWORD.
        if ops and ops[0].type==X86_OP_REG and ops[0].size==4:
            dest=i.reg_name(ops[0].reg)
            if i.mnemonic in ('xor','sub') and len(ops)>1 and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
                regs[dest]=0;evidence.append(q)
            elif i.mnemonic=='mov' and len(ops)>1:regs[dest]=val(ops[1]);evidence.append(q)
            elif i.mnemonic not in ('cmp','test'):regs[dest]=None
        elif ops and ops[0].type==X86_OP_REG and i.mnemonic not in ('cmp','test'):
            # Invalidate containing 32-bit register on an 8/16-bit definition.
            name=i.reg_name(ops[0].reg)
            for full in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'):
                if name==full[1:] or full[1] in name[:1] and name in ('al','ah','bl','bh','cl','ch','dl','dh'):regs[full]=None
    value=(stack[-2] if len(stack)>=3 else None) if user else regs.get('edx')
    return value,evidence


def desired_zero(context,call_rva,user):
    value,evidence=desired_constant(context,call_rva,user)
    return value==0,evidence


def main():
    O.mkdir(exist_ok=False)
    audit=json.loads((R/'reports/interlocked-v34/audit.json').read_text())
    inline=json.loads((R/'reports/native-atomic-opportunities/loop-review.json').read_text())
    candidates=[];verified={};calls=collections.Counter();with_retry=[]
    for row in audit['all_import_images']:
        cas=[c for c in row['calls'] if c['name']=='InterlockedCompareExchange']
        if not cas:continue
        path=Path(row['source']);raw=path.read_bytes();assert d.sha(raw)==row['sha256']
        p=d.pefile.PE(data=raw);verified[str(path)]=dict(sha256=row['sha256'],module=row['module'])
        for c in cas:
            assert p.get_data(c['rva'],c['size']).hex()==c['bytes']
            for q in c['context']:assert p.get_data(q['rva'],len(bytes.fromhex(q['bytes']))).hex()==q['bytes']
            user=c['dll'].lower()=='kernel32.dll';calls['user' if user else 'kernel']+=1
            zero,evidence=desired_zero(c['context'],c['rva'],user)
            if not zero:continue
            result=dict(module=row['module'],source=str(path),sha256=row['sha256'],rva=c['rva'],mode='user' if user else 'kernel',
                        desired_zero_local_evidence=evidence,context=c['context'],retry_windows=c['retry_windows'],applied=False,
                        classification='zero desired value; no whole-loop equivalence proved')
            candidates.append(result)
            if c['retry_windows']:with_retry.append(result)
    inline_zero=[]
    for row in inline['loops']:
        if row.get('review',{}).get('desired')!="('const', 0)":continue
        path=Path(row['source']);raw=path.read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
        for q in row['instructions']:assert p.get_data(q['rva'],len(bytes.fromhex(q['bytes']))).hex()==q['bytes']
        inline_zero.append(dict(row,applied=False,classification='Symbolic zero requires control-flow and partial-register revalidation'))
    report=dict(status='DISCOVERY_BYTES_VERIFIED_NOT_APPLIED',calls_reviewed=dict(calls),
        source_images_verified=len(verified),source_images=verified,zero_desired_candidates=len(candidates),
        candidates=candidates,zero_candidates_with_nearby_backward_edges=len(with_retry),
        inline_retry_windows_reviewed=len(inline['loops']),inline_symbolic_zero=inline_zero,
        scope='399 known imported CAS sites, including register-held imports, plus 273 existing inline retry-window reviews; source hashes and recorded bytes revalidated',
        limitations=['Local constant discovery is incomplete for distant/merged definitions and explicit stack-slot argument stores',
                     'A nearby backward edge can be traversal/wait/revalidation, not a pure CAS retry',
                     'Not a claim that every instruction or dynamic API resolution is covered'],vm_modified=False)
    (O/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    summary=[dict(module=x['module'],rva=hex(x['rva']),mode=x['mode'],retry_windows=len(x['retry_windows'])) for x in candidates]
    print(json.dumps(dict(calls=dict(calls),images=len(verified),zero_candidates=len(candidates),user_candidates=[x for x in summary if x['mode']=='user'],retry_candidates=[x for x in summary if x['retry_windows']],inline_zero=[dict(module=x['module'],rva=hex(x['cmp_rva'])) for x in inline_zero]),indent=2),flush=True)


if __name__=='__main__':main()
