"""Resumable direct CFG expansion and separate possible code-pointer roots."""
import argparse,collections,struct
from pathlib import Path
from dxt_v64_common import R,OUT,dependency,read,put,sha
import direct_386_backend as D


def explore(pe,cs,roots,previous,budget):
    known={int(k):v for k,v in previous.get('known',{}).items()};edges=previous.get('edges',[]);indirect=previous.get('indirect',[]);failed=previous.get('failed',[])
    queue=collections.deque(previous.get('pending',[])+sorted(set(roots)-set(previous.get('roots',[]))))
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    while queue and len(known)<budget:
        pc=queue.popleft()
        while pc not in known and len(known)<budget:
            section=pe.get_section_by_rva(pc)
            if section is None or not section.Characteristics&0x20000000:break
            ins=next(md.disasm(pe.get_data(pc,15),pc,count=1),None)
            if ins is None:failed.append(pc);break
            known[pc]=ins.size;nextpc=pc+ins.size;stop=ins.group(cs.CS_GRP_RET) or ins.mnemonic in ('iret','iretd','hlt','ud2','int3')
            if ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP):
                if ins.operands and ins.operands[0].type==cs.x86.X86_OP_IMM:
                    target=ins.operands[0].imm;edges.append(dict(source=pc,target=target,kind=ins.mnemonic));queue.append(target)
                else:indirect.append(dict(RVA=pc,bytes=ins.bytes.hex(),assembly=ins.mnemonic+' '+ins.op_str))
                if ins.mnemonic in ('jmp','ljmp'):stop=True
            if stop:break
            edges.append(dict(source=pc,target=nextpc,kind='fallthrough'))
            pc=nextpc
            if len(known)>=budget:queue.append(pc)
    return dict(known=known,edges=edges,indirect=indirect,failed=sorted(set(failed)),pending=list(dict.fromkeys(queue)),roots=sorted(roots),budget=budget,
        all_indirect_entries_closed=False,scope='Syntactic direct-CFG reachability; branch feasibility and exceptional control flow are separate')


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--budget',type=int,default=240000);args=ap.parse_args();cs=dependency('capstone')
    prior=read(R/'reports/atomic-contracts-v61/DXTMSFT/lane-research-v63/source-review.json');groups=collections.defaultdict(list)
    for row in prior['rows']:groups[row['image_sha256']].append(row)
    reviews=[];coverage=[]
    for digest,rows in groups.items():
        raw=Path(rows[0]['path']).read_bytes();assert sha(rows[0]['path'])==digest
        pe=D.pefile.PE(data=raw,fast_load=True);pe.parse_data_directories(directories=[0,5])
        roots={pe.OPTIONAL_HEADER.AddressOfEntryPoint}-{0};roots.update(e.address for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
        dest=OUT/'reachability'/f'{digest}-direct.json';old=read(dest) if dest.exists() else {}
        direct=explore(pe,cs,roots,old,args.budget);put('reachability/'+dest.name,direct)
        relocations=[e.rva for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
        pointer_roots=set()
        for at in relocations:
            data=pe.get_data(at,4)
            if len(data)!=4:continue
            target=struct.unpack('<I',data)[0]-pe.OPTIONAL_HEADER.ImageBase;section=pe.get_section_by_rva(target)
            if section is not None and section.Characteristics&0x20000000:pointer_roots.add(target)
        pointer_path=OUT/'reachability'/f'{digest}-possible-pointer-roots.json';oldp=read(pointer_path) if pointer_path.exists() else {}
        possible=explore(pe,cs,roots|pointer_roots,oldp,args.budget);put('reachability/'+pointer_path.name,possible)
        for row in rows:
            pos=row['RVA'];sizes=[len(o['hex'])//2 for o in row['instructions']];starts=[]
            for size in sizes:starts.append(pos);pos+=size
            direct_boundaries=all(direct['known'].get(p)==s for p,s in zip(starts,sizes));pointer_boundaries=all(possible['known'].get(p)==s for p,s in zip(starts,sizes))
            internal=[e for e in possible['edges'] if row['RVA']<e['target']<pos and e['source'] not in starts]
            literal=[]
            for target in starts:
                needle=struct.pack('<I',pe.OPTIONAL_HEADER.ImageBase+target);at=raw.find(needle)
                while at>=0:
                    literal.append(dict(target=target,file_offset=at,kind='absolute-address-bytes; not necessarily a reference'));at=raw.find(needle,at+1)
            quarantine=row['classification'] in ('QUARANTINED_TABLE_PATTERN','ALTERNATE_ENTRY_INSIDE_66_PREFIX_PENDING')
            reviews.append(dict(image_sha256=digest,module=row['module'],RVA=row['RVA'],old=row['old'],new=row['new'],
                previous_classification=row['classification'],direct_boundaries=direct_boundaries,possible_pointer_root_boundaries=pointer_boundaries,
                newly_seen_direct=direct_boundaries and not row['all_three_boundaries_seen'],
                internal_incoming_edges=internal,relocation_overlaps=[r for r in relocations if r<pos and r+4>row['RVA']],absolute_byte_matches=literal,
                quarantined=quarantine,code_observers='OPEN',all_indirect_entries_closed=False,certified_bytes=0,integration_certificate=None))
        coverage.append(dict(module=rows[0]['module'],image_sha256=digest,direct_instructions=len(direct['known']),direct_pending=len(direct['pending']),
            indirect_sites=len(direct['indirect']),possible_code_pointer_roots=len(pointer_roots),pointer_instructions=len(possible['known']),pointer_pending=len(possible['pending']),
            previous_direct_count=next(x['decoded_instructions'] for x in prior['coverage'] if x['image_sha256']==digest)))
        pe.close();print('CFG',rows[0]['module'],len(direct['known']),len(possible['known']),flush=True)
    put('reachability/summary.json',dict(rows=reviews,coverage=coverage,budget=args.budget,certified_bytes=0,
        pointer_roots_are_hypotheses_not_reachability_proofs=True,unresolved_indirect_paths_preserved=True))


if __name__=='__main__':main()
