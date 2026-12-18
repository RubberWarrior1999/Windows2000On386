"""Conservative instruction-boundary review; no reachability certificates."""
import collections
import hashlib
import json
from pathlib import Path
import direct_386_backend as D
from research_dxt_lanes_v63 import OUT,dependency,save


def boundaries(pe,cs,budget=60000):
    pe.parse_data_directories(directories=[D.pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    roots={pe.OPTIONAL_HEADER.AddressOfEntryPoint}
    roots.update(s.address for s in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not s.forwarder)
    queue=collections.deque(sorted(roots-{0}));known={};unresolved=[];attempted=set()
    decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);decoder.detail=True
    while queue and len(known)<budget:
        at=queue.popleft()
        if at in attempted:continue
        attempted.add(at);section=pe.get_section_by_rva(at)
        if section is None or not section.Characteristics&0x20000000:continue
        block=list(decoder.disasm(pe.get_data(at,128),at))
        for ins in block:
            if ins.address in known:break
            known[ins.address]=ins.size
            if len(known)>=budget:break
            if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ('iret','iretd','hlt','ud2'):break
            if ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP):
                if ins.operands and ins.operands[0].type==cs.x86.X86_OP_IMM:queue.append(ins.operands[0].imm)
                else:unresolved.append(ins.address)
                if ins.mnemonic in ('jmp','ljmp'):break
            if ins==block[-1]:queue.append(ins.address+ins.size)
    return known,dict(decoded_instructions=len(known),budget=budget,budget_exhausted=bool(queue),
        unresolved_indirect_instructions=unresolved,roots=sorted(roots),
        method='Recursive descent from PE entry/exports and immediate call/branch targets; no path feasibility or indirect closure')


def main():
    cs=dependency('capstone')
    inventory=json.loads((OUT/'corpus-inventory.json').read_text())
    images=json.loads(Path('reports/helper-closure-v59/inventory.json').read_text())['images']
    names={x['image_sha256']:x['module'] for x in images};groups=collections.defaultdict(list)
    for p in (OUT/'corpus-groups').glob('*.json'):
        group=json.loads(p.read_text())
        if group['potential_bytes_each']<=0:continue
        best=next(c for c in group['candidates'] if c['bytes']==group['best_size'])
        for row in group['sites']:groups[row['image_sha256']].append(dict(row,new=best['hex'],potential_bytes=group['potential_bytes_each'],proof=best['proof']))
    reviewed=[];coverage=[]
    all_starts={(r['image_sha256'],r['RVA']):r for r in inventory['windows']}
    for digest,rows in sorted(groups.items()):
        path=Path(rows[0]['path']);raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest
        pe=D.pefile.PE(data=raw,fast_load=True);known,status=boundaries(pe,cs)
        coverage.append(dict(image_sha256=digest,module=names.get(digest),**status))
        for row in rows:
            at=row['RVA'];old=bytes.fromhex(row['old']);assert pe.get_data(at,len(old))==old
            pos=at;matched=True
            for op in row['instructions']:
                size=len(op['hex'])//2
                if known.get(pos)!=size:matched=False
                pos+=size
            previous=all_starts.get((digest,at-1))
            prefixed=bool(previous and previous['old'].startswith('66'+row['old']))
            context=pe.get_data(max(at-24,0),len(old)+48)
            # Positive evidence of table-like words, not a declaration that all
            # unvisited bytes are data. Keep the bytes for independent review.
            tabular=any(sum(context[j:j+2]==bytes([v,255]) for j,v in zip(range(start,start+32,2),range(context[start],context[start]+16)))>=14
                        for start in range(max(0,len(context)-32)) if context[start]<=240)
            kind='QUARANTINED_TABLE_PATTERN' if tabular else 'ALTERNATE_ENTRY_INSIDE_66_PREFIX_PENDING' if prefixed else 'DIRECT_RECURSIVE_BOUNDARIES' if matched else 'BOUNDARY_OR_REACHABILITY_PENDING'
            reviewed.append(dict(row,module=names.get(digest),classification=kind,
                all_three_boundaries_seen=matched,starts_inside_other_66_candidate=prefixed,
                table_pattern=tabular,context_hex=context.hex(),certified_bytes=0,integration_certificate=None))
        pe.close();print('Boundary review',names.get(digest),len(rows),len(known),'instructions',flush=True)
    save('source-review.json',dict(rows=reviewed,coverage=coverage,
        counts=dict(collections.Counter(r['classification'] for r in reviewed)),
        certified_bytes=0,all_indirect_entries_closed=False,
        note='Even directly decoded paths do not certify input feasibility, all entries, exceptions, relocation, code readers, or benefit. Overlaps are not additive.'))


if __name__=='__main__':main()
