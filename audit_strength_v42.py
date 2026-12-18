"""Same-size 386 strength reductions, with bounded all-path flag-kill proof.

Only original executable sections are searched. Register-only windows retain
instruction/relocation boundaries; existing compatibility proof windows are
excluded. Discovery in unreachable/ambiguous code is never patch authority.
"""
import json,collections,struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from capstone.x86_const import *
from resolve_indirect_cas_v40 import graph
import capstone.x86_const as xc

R=d.R;O=R/'reports/strength-v42';FLAGS=('CF','PF','AF','ZF','SF','OF')


def masks(flag,actions):return sum(getattr(xc,'X86_EFLAGS_'+a+'_'+flag,0) for a in actions)


def flag_proof(p,fw,start,needed,origin_page=None):
    visited=set();rows={};terminals=[]
    def walk(at,need,depth=0):
        key=(at,tuple(sorted(need)))
        if not need:return True
        if origin_page is not None and at&~4095!=origin_page:terminals.append((at,'possible instruction-fetch fault on a different page'));return False
        if key in visited:terminals.append((at,'cycle before definite flag overwrite'));return False
        if depth>24 or len(visited)>160:terminals.append((at,'bounded flag proof'));return False
        visited.add(key)
        if at not in fw:terminals.append((at,'decode boundary'));return False
        n,op,args=fw[at];i=next(d.MD.disasm(p.get_data(at,n),at));rows[at]=dict(rva=at,bytes=i.bytes.hex(),asm=op+' '+args)
        reads={f for f in need if i.eflags&masks(f,('TEST','PRIOR'))}
        if reads:terminals.append((at,'live flags read: '+','.join(sorted(reads))));return False
        # A fault or call can expose a changed flag before its overwrite.
        pure={'mov','movzx','movsx','lea','nop','add','sub','adc','sbb','and','or','xor','cmp','test','inc','dec','neg','not','imul','shl','sal','shr','sar','rol','ror','rcl','rcr','shld','shrd','bsf','bsr','bt','bts','btr','btc','xchg','lahf','sahf','clc','stc','cmc','cld','std'}
        if op not in pure and not op.startswith(('j','set')):
            terminals.append((at,'instruction may fault or is outside native 386 flag proof'));return False
        if op in ('call','ret','retf','iret','iretd','push','pushfd','pop','popfd','int','int3') or any(a.type==X86_OP_MEM for a in i.operands) and op!='lea':
            terminals.append((at,'faulting/control boundary before flag overwrite'));return False
        killed={f for f in need if i.eflags&masks(f,('MODIFY','RESET','SET'))}
        if op in ('shl','sal','shr','sar','rol','ror','rcl','rcr','shld','shrd'):
            count=i.operands[-1]
            if count.type!=X86_OP_IMM:killed=set()  # CL can be zero.
            else:
                shift_count=count.imm&31
                if not shift_count:killed=set()
                elif op in ('shl','sal','shr','sar','shld','shrd'):
                    killed&={'CF','SF','ZF','PF'}|({'OF'} if shift_count==1 else set())
                    if shift_count>i.operands[0].size*8:killed.discard('CF')
                else:
                    # A full rotate is also a no-op; keep only definitely defined flags.
                    width=i.operands[0].size*8+(op in ('rcl','rcr'))
                    if not shift_count%width:killed=set()
                    else:killed&={'CF'}|({'OF'} if shift_count==1 else set())
        need=need-killed
        if not need:return True
        if op.startswith('j'):
            if not i.operands or i.operands[0].type!=X86_OP_IMM:terminals.append((at,'indirect control'));return False
            branches=[i.operands[0].imm] if op=='jmp' else [at+n,i.operands[0].imm]
            return all(walk(x,set(need),depth+1) for x in branches)
        return walk(at+n,need,depth+1)
    good=walk(start,set(needed))
    return dict(proved=good,flags_requiring_kill=sorted(needed),instructions=sorted(rows.values(),key=lambda x:x['rva']),barriers=terminals)


def forbidden_windows(module):
    ranges=[]
    def add(plan):
        if 'rva' in plan and ('window_size' in plan or 'window_bytes' in plan):
            n=plan.get('window_size',len(bytes.fromhex(plan.get('window_bytes',''))));ranges.append((plan['rva'],plan['rva']+n))
        for k in ('guards','extra_guards'):
            for g in plan.get(k,[]):add(g)
    for name in ('installer-v34/direct-drivers.json','installer-v35/user-atomics.json','installer-v33/user-native-atomics.json'):
        r=json.loads((R/name).read_text())
        for m in r.get('modules',[]):
            if m.get('module')==module:
                for p in m.get('selected',[]):add(p)
    if module=='ntdll.dll':
        r=json.loads((R/'installer-v32/user-bswap.json').read_text())
        for p in r['selected']:add(p)
        ranges.append((r['hook_rva'],r['hook_rva']+len(bytes.fromhex(r['original_prefix']))))
    if module in ('ntoskrnl.exe','ntkrnlmp.exe'):
        r=json.loads((R/'installer-v41'/(module+'.manifest.json')).read_text())
        for p in r['direct_privileged_backend']['selected']:add(p)
        ranges.append((r['direct_privileged_backend']['gate_rva'],r['direct_privileged_backend']['gate_rva']+24))
    if module=='win32k.sys':
        r=json.loads((R/'installer-v41/graphics.json').read_text());m=next(x for x in r['modules'] if x['module']==module)
        for p in m['cas_extension']['plans']:
            ranges.append((p['rva'],p['rva']+6))
            for g in p['guards']:add(g)
    return ranges


def main():
    sources=json.loads((O/'sources.json').read_text());modules=[]
    for row in sources['modules']:
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);fw,prev,direct,fixed,rel=b.index_image(p)
        forbidden=forbidden_windows(row['module']);cut=min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')),default=p.OPTIONAL_HEADER.SizeOfImage)
        # Strong ordinary roots; relocated callbacks are included only when
        # they have a recognizable frame prologue, and kept as such in evidence.
        roots={p.OPTIONAL_HEADER.AddressOfEntryPoint:'entry'}
        roots.update({x.address:'export' for x in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder})
        for at in rel:
            target=int.from_bytes(p.get_data(at,4),'little')-p.OPTIONAL_HEADER.ImageBase
            if 0<=target<cut and p.get_data(target,3) in (b'\x55\x8b\xec',b'\x8b\xff\x55'):roots.setdefault(target,'relocated frame callback')
        reachable=set();todo=list(roots);seen=set();ambiguities=set()
        while todo:
            root=todo.pop()
            if root in seen or not 0<=root<cut:continue
            seen.add(root);ins,edges,unknown,bad=graph(p,root);reachable.update(ins);ambiguities.update(bad)
            for i in ins.values():
                if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm not in seen:todo.append(i.operands[0].imm)
        candidates=[];imul_inventory=[]
        for at,(n,op,args) in fw.items():
            if at>=cut:continue
            if op not in ('shl','sal','imul'):continue
            i=next(d.MD.disasm(p.get_data(at,n),at));oper=i.operands;kind=None;new=None;need=set(FLAGS);saving=None;end=at+n;old_cycles=new_cycles=None
            if op=='imul':
                imul_inventory.append(dict(rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,
                    multiplier=oper[-1].imm if oper and oper[-1].type==X86_OP_IMM else None,
                    recovered_code=at in reachable and at not in ambiguities))
            try:
                if op in ('shl','sal') and len(oper)==2 and oper[0].type==X86_OP_REG and oper[1].type==X86_OP_IMM:
                    reg=i.reg_name(oper[0].reg);count=oper[1].imm
                    if b.FAMILIES.get(reg,('',0))[0]=='esp':continue
                    if count==1 and (i.modrm>>3)&7==4 and not any(x for x in i.prefix if x not in (0,0x66)):
                        kind='SHL1_TO_ADD';new=d.asm(f'add {reg},{reg}',at);need={'AF'};old_cycles=3;new_cycles=2;saving=1
                    # A two-instruction scale+base can fit one LEA exactly.
                    nxt=fw.get(at+n)
                    if count in (1,2,3) and oper[0].size==4 and nxt and nxt[1]=='add':
                        j=next(d.MD.disasm(p.get_data(at+n,nxt[0]),at+n));a=j.operands
                        if len(a)==2 and a[0].type==a[1].type==X86_OP_REG and a[0].reg==oper[0].reg and a[1].reg!=a[0].reg:
                            other=j.reg_name(a[1].reg);proposal=d.asm(f'lea {reg},[{other}+{reg}*{1<<count}]',at)
                            if len(proposal)<=n+j.size:
                                # Prefer bigger savings only after the full
                                # flag proof; individual ADD candidate retained.
                                proof=flag_proof(p,fw,at+n+j.size,set(FLAGS))
                                if proof['proved'] and len(proposal)==n+j.size:kind='SCALE_ADD_TO_LEA';new=proposal;end=at+n+j.size;need=set(FLAGS);old_cycles=5;new_cycles=2;saving=3
                elif op=='imul' and len(oper)==3 and oper[0].type==oper[1].type==X86_OP_REG and oper[2].type==X86_OP_IMM:
                    factor=oper[2].imm;dst=i.reg_name(oper[0].reg);src=i.reg_name(oper[1].reg)
                    if oper[0].size not in (2,4) or b.FAMILIES.get(src,('',0))[0]=='esp' or b.FAMILIES.get(dst,('',0))[0]=='esp':continue
                    if factor in (2,3,4,5,8,9):
                        full=b.FAMILIES[src][0]
                        if factor in (4,8):
                            sequence=([] if dst==src else [f'mov {dst},{src}'])+[f'shl {dst},{2 if factor==4 else 3}']
                            kind='IMUL_CONSTANT_TO_SHIFT';new=d.asm(';'.join(sequence),at);new_cycles=3+(0 if dst==src else 2)
                        else:
                            expression=f'{full}+{full}' if factor==2 else f'{full}+{full}*{factor-1}'
                            kind='IMUL_CONSTANT_TO_LEA';new=d.asm(f'lea {dst},[{expression}]',at);new_cycles=2
                        # IMUL defines CF/OF only; its other arithmetic flags are undefined.
                        need={'CF','OF'};old_cycles=max((factor-1).bit_length(),3)+6;saving=old_cycles-new_cycles
            except Exception:continue
            if kind is None:continue
            reasons=[]
            if len(new)>end-at:reasons.append('replacement exceeds original size')
            if len(new)<end-at:reasons.append('would require padding or moving a following instruction; no NOP/self-MOV padding admitted')
            if at not in reachable or at in ambiguities:reasons.append('not in unambiguous recovered ordinary code')
            if any(at<t<end for t in set(direct)|fixed):reasons.append('known interior branch/entry')
            if any(at<r+4 and end>r for r in rel):reasons.append('original relocation overlaps replacement')
            if any(at<hi and end>lo for lo,hi in forbidden):reasons.append('existing compatibility proof/patch window')
            proof=flag_proof(p,fw,end,need)
            if not proof['proved']:reasons.append('required flags not proved dead before observation/fault')
            before=p.get_data(at,end-at);replacement=new
            candidates.append(dict(rva=at,end_rva=end,kind=kind,before=before.hex(),replacement=replacement.hex(),
                asm=op+' '+args,source_instructions=[dict(rva=a,bytes=p.get_data(a,sz).hex(),asm=o+' '+arg) for a,(sz,o,arg) in fw.items() if at<=a<end],
                accepted=not reasons,reasons=reasons,flag_proof=proof,nominal_80386_cycles_saved=saving,
                old_80386_cycles=old_cycles,new_80386_cycles=new_cycles,
                branch_and_relocation_vetoes_checked=True,same_size=len(replacement)==len(before)))
        # Do not apply two overlapping windows even if both local proofs pass.
        occupied=[]
        for c in sorted(candidates,key=lambda x:(x['kind']!='SCALE_ADD_TO_LEA',x['rva'])):
            if c['accepted']:
                if any(c['rva']<hi and c['end_rva']>lo for lo,hi in occupied):c['accepted']=False;c['reasons'].append('overlaps another accepted reduction')
                else:occupied.append((c['rva'],c['end_rva']))
        modules.append(dict(**row,candidates=candidates,imul_inventory=imul_inventory,accepted=sum(c['accepted'] for c in candidates),recovered_code_instructions=len(reachable),
            original_code_cut_rva=cut,existing_proof_ranges=len(forbidden),root_scope='Entry/exports/direct calls and relocated frame callbacks; other indirect entries unresolved'))
        print(row['module'],len(candidates),'candidates',sum(c['accepted'] for c in candidates),'accepted',flush=True)
    report=dict(status='STATIC_PROOFS_COMPLETE_NOT_APPLIED',modules=modules,accepted=sum(m['accepted'] for m in modules),
        counts=dict(collections.Counter(c['kind'] for m in modules for c in m['candidates'] if c['accepted'])),
        theoretical_source='Intel 80386 Programmer Reference Manual 1986: ADD rr 2, SHL reg 3, LEA 2; AF undefined for shift',
        runtime_frequency_measured=False,live_386_performance_measured=False,vm_modified=False)
    target=O/'audit-expanded.json';assert not target.exists();target.write_text(json.dumps(report,indent=2)+'\n');print('Accepted',report['accepted'],report['counts'],flush=True)


if __name__=='__main__':main()
