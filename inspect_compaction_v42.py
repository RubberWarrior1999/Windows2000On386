"""Constrained second pass over the exact native bodies retained by v41.

Space is not pooled across fault PCs/shared entries. Potential byte savings
remain layout proposals; eight measured local refinements were built in v42.
"""
import json,collections,statistics
from pathlib import Path
import direct_386_backend as d
from audit_equivalent_encodings_v42 import rows
from audit_strength_v42 import flag_proof
R=d.R;O=R/'reports/encodings-v42'

class Overlay:
    def __init__(self,p,start,body):self.p=p;self.start=start;self.body=body
    def get_data(self,at,n):
        raw=bytearray(self.p.get_data(at,n));lo=max(at,self.start);hi=min(at+n,self.start+len(self.body))
        if lo<hi:raw[lo-at:hi-at]=self.body[lo-self.start:hi-self.start]
        return bytes(raw)

def main():
    counts=collections.Counter();candidates=[];helpers=[];groups=[]
    for row in rows():
        p=d.pefile.PE(row['path']);lock_slots=set();cfg=getattr(getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None),'struct',None)
        if cfg and getattr(cfg,'LockPrefixTable',0):
            at=cfg.LockPrefixTable-p.OPTIONAL_HEADER.ImageBase
            for pos in range(0,4096,4):
                value=int.from_bytes(p.get_data(at+pos,4),'little')
                if not value:break
                lock_slots.add(value-p.OPTIONAL_HEADER.ImageBase)
        for plan in row['selected']:
            if plan.get('thunk_bytes'):
                body=bytes.fromhex(plan['thunk_bytes']);last=list(d.MD.disasm(body,plan['thunk_rva']))[-1]
                helpers.append(dict(module=row['module'],op=plan.get('op',plan.get('kind')),source_rva=plan['rva'],source_window=plan['window_size'],
                    existing_helper_bytes=len(body),minimum_body_copy_bytes=len(body)-(last.size if last.mnemonic=='jmp' else 0),
                    copy_alone_not_an_inline_proof=True,reason='Relative edges, cold replay, stack/flags and memory admission must remain valid'))
            for kind,start,body in ([('native_inline',plan['rva'],bytes.fromhex(plan['replacement_bytes']))] if plan.get('replacement_bytes') else [])+([('helper',plan['thunk_rva'],bytes.fromhex(plan['thunk_bytes']))] if plan.get('thunk_bytes') else []):
                ins={i.address:i for i in d.MD.disasm(body,start)};fw={at:(i.size,i.mnemonic,i.op_str) for at,i in ins.items()};targets=set();reachable=set();todo=[start]
                for i in ins.values():
                    if i.mnemonic.startswith(('j','call')) and i.operands and i.operands[0].type==d.X86_OP_IMM:targets.add(i.operands[0].imm)
                while todo:
                    at=todo.pop()
                    if at in reachable or at not in ins:continue
                    reachable.add(at);i=ins[at]
                    if i.mnemonic in ('ret','retf','iret','iretd','ud2','int3'):continue
                    if i.mnemonic=='jmp':
                        if i.operands[0].type==d.X86_OP_IMM:todo.append(i.operands[0].imm)
                    else:
                        todo.append(at+i.size)
                        if i.mnemonic.startswith('j') and i.operands[0].type==d.X86_OP_IMM:todo.append(i.operands[0].imm)
                local=[];view=Overlay(p,start,body)
                for at in sorted(reachable):
                    i=ins[at];op=i.mnemonic;a=i.operands;reason=None;amount=0;need=set();end=at+i.size
                    if op=='nop':
                        if at in lock_slots:counts['loader_NOP_slots_preserved']+=1;continue
                        reason='Reachable NOP; can only be absorbed in a proved same-end layout';amount=i.size
                    elif op=='mov' and len(a)==2 and a[0].type==a[1].type==d.X86_OP_REG and a[0].reg==a[1].reg:reason='Redundant same-width register MOV';amount=i.size
                    elif op=='lea' and a[0].type==d.X86_OP_REG and not a[1].mem.index and not a[1].mem.disp and a[1].mem.base==a[0].reg and i.addr_size==a[0].size:reason='Identity LEA';amount=i.size
                    elif op in ('add','sub','or','xor','and') and len(a)==2 and a[0].type==d.X86_OP_REG and a[1].type==d.X86_OP_IMM:
                        mask=(1<<(a[0].size*8))-1
                        if (op=='and' and a[1].imm&mask==mask) or (op!='and' and a[1].imm&mask==0):reason='Value-preserving ALU; flags must be dead';amount=i.size;need={'CF','PF','AF','ZF','SF','OF'}
                    elif op in ('shl','sal','shr','sar') and len(a)==2 and a[0].type==d.X86_OP_REG and a[1].type==d.X86_OP_IMM and a[1].imm&31==0:reason='Zero-count register shift';amount=i.size
                    j=ins.get(end)
                    if op in ('not','neg','inc','dec') and j is not None and a and a[0].type==d.X86_OP_REG and j.operands and j.operands[0].type==d.X86_OP_REG and a[0].reg==j.operands[0].reg:
                        inverse=(op==j.mnemonic and op in ('not','neg')) or (op,j.mnemonic) in (('inc','dec'),('dec','inc'))
                        if inverse and end not in targets:
                            reason='Register inverse pair';amount=i.size+j.size;end+=j.size;need=set() if op=='not' else {'CF','PF','AF','ZF','SF','OF'}
                    if op.startswith('j') and i.operands and i.operands[0].type==d.X86_OP_IMM and i.size>2:
                        target=i.operands[0].imm
                        if -128<=target-(at+2)<=127:
                            reason='Documented short branch preserves its target; conditional fallthrough needs block repacking';amount=i.size-2;need=set()
                    if reason:
                        proof=flag_proof(view,fw,end,need,at&~4095)
                        why=[]
                        if any(at<t<end for t in targets):why.append('Shared/internal target inside proposed removal')
                        if not proof['proved']:why.append('Observable flags or a synchronous-fault boundary')
                        rec=dict(module=row['module'],sha256=row['sha256'],owner_patch_rva=plan['rva'],region=start,kind=kind,rva=at,bytes=body[at-start:end-start].hex(),
                            reason=reason,potential_bytes=amount,local_dataflow_pass=not why,rejections=why,flag_proof=proof,applied=False)
                        local.append(rec);counts['second_pass_candidates']+=1;counts['locally_validated_candidate_bytes']+=amount if not why else 0
                candidates.extend(local);groups.append(dict(module=row['module'],owner_patch_rva=plan['rva'],function_or_region_anchor=start,kind=kind,
                    potential_bytes=sum(x['potential_bytes'] for x in local if x['local_dataflow_pass']),actual_poolable_bytes=0,
                    budget_constraint='No global pooling: fault PCs, branch/entry addresses, loader slots, relocation fields and continuation PCs are fixed until a complete layout proof'))
    graphics=json.loads((R/'installer-v41/graphics.json').read_text());small=[]
    for row in graphics['modules']:
        for update in row['v41_updates']:
            if update['kind']!='register_only_bswap':continue
            source=update['plan']['window_size'];payload=update['new_code_size']-5
            small.append(dict(module=row['module'],source_rva=update['rva'],source_bytes=source,register_only_inline_bytes=payload,additional_contiguous_bytes_needed=payload-source,
                validated_neighbor_savings=0,decision='Not reintegrated: original stores/branch entries are anchors; no validated contiguous budget fills this deficit'))
    enc=json.loads((R/'installer-v42/encodings.json').read_text())
    result=dict(status='SECOND_PASS_RESEARCH_COMPLETE_WITH_EXPLICIT_LAYOUT_LIMITS',priority_order=['BSWAP','XADD','CMPXCHG','CMPXCHG8B and INVLPG only with residual proved space'],
        counters=dict(counts),register_BSWAP_blocks=small,helper_size_inventory=helpers,source_block_and_function_budgets=groups,candidates=candidates,
        actual=dict(bytes_reused=enc['bytes_reused'],bytes_freed_for_other_helpers=0,NOPs_eliminated=enc['NOPs_eliminated'],trampolines_eliminated=0,new_helpers_reintegrated=0),
        rejected_shortcuts=['No dropping kernel PTE/COW admission','No deleting IAT/code-hook guards without immutable-import proof','No removing loader LockPrefixTable slots',
            'No pooling noncontiguous function bytes across fault PCs/shared entries','No added CLI/STI in user mode','No replacing the slower measured CALL-prefix variant'],
        lower_priority_result='CMPXCHG8B and INVLPG left unchanged; no residual validated insertion budget after the first three families',
        measured_hypothetical_BSWAP_inlining='~19.87 emulated clocks per operation in isolated microbenchmark; not an applied Windows speedup',
        global_optimality_or_absence_of_other_opportunities_not_claimed=True)
    (O/'compaction-research.json').write_text(json.dumps(result,indent=2)+'\n');print('COMPACTION',dict(counts),'actual',result['actual'],flush=True)

if __name__=='__main__':main()
