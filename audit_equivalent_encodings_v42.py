"""Inventory documented encodings in exact retained native patch/helper bodies.

An equivalence catalogue is not permission to relocate a field or move an
exception PC. Timing and block-layout validation remain per applied candidate.
"""
import json,gzip,collections,functools,bisect
from pathlib import Path
import direct_386_backend as d
from equivalent_386_encodings import variants
R=d.R;O=R/'reports/encodings-v42'

def rows():
    result={}
    for name in ('installer-v34/direct-drivers.json','installer-v34/interlocked.json','installer-v35/user-atomics.json','installer-v41/graphics.json'):
        for row in json.loads((R/name).read_text()).get('modules',[]):result[row['sha256']]=row
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        m=json.loads((R/'installer-v41'/(name+'.manifest.json')).read_text());result[m['output_sha256']]=dict(module=name,path=str(R/'installer-v41'/name),sha256=m['output_sha256'],selected=m['direct_privileged_backend']['selected'])
    current={x['sha256']:x for x in json.loads((R/'reports/strength-v42/exhaustive/current-media.json').read_text())['modules']}
    for sha,row in result.items():
        if sha in current:yield dict(row,path=current[sha]['path'])

@functools.lru_cache(maxsize=100000)
def options(raw):return variants(raw)

def main():
    O.mkdir(exist_ok=True);counts=collections.Counter();records=[];modules=[];budgets=[]
    for row in rows():
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);seen=set();local=[]
        relocation=sorted(e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3)
        lock_slots=set();config=getattr(getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None),'struct',None)
        if config and getattr(config,'LockPrefixTable',0):
            ptr=config.LockPrefixTable-p.OPTIONAL_HEADER.ImageBase
            for offset in range(0,4096,4):
                value=int.from_bytes(p.get_data(ptr+offset,4),'little')
                if not value:break
                lock_slots.add(value-p.OPTIONAL_HEADER.ImageBase)
        bodies=[]
        for plan in row['selected']:
            if plan.get('replacement_bytes'):bodies.append((plan['rva'],bytes.fromhex(plan['replacement_bytes']),'runtime_inline',plan['rva']))
            if plan.get('thunk_bytes'):bodies.append((plan['thunk_rva'],bytes.fromhex(plan['thunk_bytes']),'existing_helper',plan['rva']))
        for start,body,kind,owner in bodies:
            instructions={i.address:i for i in d.MD.disasm(body,start)};reachable=set();todo=[start]
            while todo:
                at=todo.pop()
                if at in reachable or at not in instructions:continue
                reachable.add(at);i=instructions[at];op=i.mnemonic
                if op in ('ret','retf','iret','iretd','ud2','int3'):continue
                if op=='jmp':
                    if i.operands[0].type==d.X86_OP_IMM:todo.append(i.operands[0].imm)
                else:
                    todo.append(at+i.size)
                    if op.startswith('j') and i.operands[0].type==d.X86_OP_IMM:todo.append(i.operands[0].imm)
            body_savings=0;body_nops=0
            for i in instructions.values():
                if i.address not in reachable:continue
                if (i.address,i.bytes.hex()) in seen:continue
                seen.add((i.address,i.bytes.hex()));counts['decoded_patch_or_helper_instructions']+=1
                alts=options(bytes(i.bytes))
                if not alts:continue
                shorter=[x for x in alts if x['size']<i.size];same=[x for x in alts if x['size']==i.size]
                nops=0;end=i.address+i.size
                while end in instructions and instructions[end].mnemonic=='nop' and end in reachable and end not in lock_slots:
                    nops+=instructions[end].size;end+=instructions[end].size
                    if nops>=4:break
                absorb=[x for x in alts if i.size<x['size']<=i.size+nops]
                if not shorter and not same and not absorb:continue
                overlaps=relocation[bisect.bisect_right(relocation,i.address-4):bisect.bisect_left(relocation,i.address+i.size)]
                record=dict(module=row['module'],source_sha256=row['sha256'],rva=i.address,owner_patch_rva=owner,kind=kind,old_bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,
                    shortest=shorter[:4],same_size=same[:4],adjacent_reachable_NOP_absorption=absorb[:4],reachable_NOP_bytes=nops,potential_bytes_saved=i.size-min(x['size'] for x in alts) if shorter else 0,
                    original_relocations=overlaps,applied=False,reason='Requires exact live-field relocation, block entry/fault-PC and timing validation; not a blind global rewrite')
                if overlaps:record['relocation_warning']='Some variants move/resize the displacement; the original relocation offsets cannot be copied blindly'
                local.append(record);counts['instructions_with_alternatives']+=1;counts['raw_local_saving_upper_bound']+=record['potential_bytes_saved']
                counts['same_size_alternatives']+=bool(same);counts['relocated_instructions_deferred']+=bool(overlaps)
                body_savings+=record['potential_bytes_saved'];body_nops+=nops if absorb else 0
            budgets.append(dict(module=row['module'],sha256=row['sha256'],region=start,kind=kind,owner_patch_rva=owner,region_bytes=len(body),
                potential_encoding_savings=body_savings,potential_adjacent_NOP_absorption=body_nops,actually_reclaimed=0,
                constraint='No pooling across memory-fault PCs, shared entries, relocation fields, branch targets or return/loader slots without a separate layout proof'))
        records.extend(local);modules.append(dict(module=row['module'],sha256=row['sha256'],bodies=len(bodies),candidates=len(local)))
        print(row['module'],'encoding candidates',len(local),flush=True)
    with gzip.open(O/'equivalent-catalog.json.gz','wt',encoding='utf-8') as f:json.dump(records,f,separators=(',',':'))
    result=dict(status='RESEARCH_CATALOG_NOT_BLINDLY_APPLIED',modules=modules,counts=dict(counts),catalog=str(O/'equivalent-catalog.json.gz'),
        raw_savings_not_contiguous_or_spendable_bytes=True,all_revisions_preserved=True,added_ignored_prefixes=False,
        supported='Zero disp8/16/32, documented ModR/M/SIB, exact DS/SS semantics, register direction opcodes, accumulator XCHG, INC/DEC forms, immediate width/accumulator forms',
        intentionally_not_equated=['INC/DEC and ADD/SUB: CF differs','NOT and XOR -1: flags differ','ADD negative and SUB positive: carry/auxiliary flags differ','LEA and ADD: flags differ','MUL/IMUL double-width forms','Undocumented opcode 82H or duplicate prefix tricks'],
        applied_changes_manifest=str(R/'installer-v42/encodings.json'))
    (O/'encoding-audit.json').write_text(json.dumps(result,indent=2)+'\n');print('CATALOG',dict(counts),flush=True)
    (O/'byte-budgets.json').write_text(json.dumps(dict(status='CONSTRAINED_BUDGETS_NOT_FREE_GLOBAL_SPACE',regions=budgets,actual_bytes_reclaimed=0,
        actually_reused_at_original_sites=json.loads((R/'installer-v42/encodings.json').read_text())['bytes_reused']),indent=2)+'\n')

if __name__=='__main__':main()
