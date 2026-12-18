"""Bounded mixed-width register search in independently hashed Win2000 images."""
import argparse
import inspect
import collections
import hashlib
import json
import re
import time
from pathlib import Path
import direct_386_backend as D
from research_dxt_lanes_v63 import OUT,G,L,dependency,proof,symbolic,save


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--groups',type=int,default=32);ap.add_argument('--seconds',type=int,default=120);args=ap.parse_args()
    z=dependency('z3');cs=dependency('capstone');started=time.perf_counter()
    decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);decoder.detail=True
    catalog=OUT.parent/'permutation-corpus-v62/images'
    proximity=json.loads((OUT.parent/'helper-proximity-v62.json').read_text())
    helper_positions=collections.defaultdict(list)
    for row in proximity['rows']:
        for h in row['helpers']:helper_positions[row['image_sha256']].append((h['helper_start'],h['helper_end']))
    atom=rb'(?:\x66?[\x89\x8b\x87][\xc0-\xff]|[\x88\x8a\x86][\xc0-\xff]|\x66?[\x91-\x97])'
    pattern=re.compile(b'(?=('+atom*3+b'))')
    windows=[];images=[];skipped=[]
    previous_inventory=OUT/'corpus-inventory.json'
    old_inventory=json.loads(previous_inventory.read_text()) if previous_inventory.exists() else {}
    cached_images={x['sha256'] for x in old_inventory.get('images',[])}
    cached_windows=collections.defaultdict(list)
    for row in old_inventory.get('windows',[]):cached_windows[row['image_sha256']].append(row)
    model_hash=hashlib.sha256((inspect.getsource(L)+inspect.getsource(G)).encode()).hexdigest()
    for record_path in sorted(catalog.glob('Windows2000-*.json')):
        record=json.loads(record_path.read_text());path=Path(record['path'])
        if not path.exists():skipped.append(dict(path=str(path),reason='missing'));continue
        raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
        if digest!=record['image_sha256']:skipped.append(dict(path=str(path),reason='changed_image'));continue
        if digest in cached_images:
            images.append(dict(path=str(path),sha256=digest))
            windows.extend(dict(row,path=str(path)) for row in cached_windows[digest])
            continue
        pe=D.pefile.PE(data=raw,fast_load=True)
        if pe.FILE_HEADER.Machine!=0x14c:pe.close();continue
        images.append(dict(path=str(path),sha256=digest))
        for section in pe.sections:
            if not section.Characteristics&0x20000000:continue
            data=section.get_data()
            for match in pattern.finditer(data):
                original=match.group(1);rva=section.VirtualAddress+match.start()
                ins=list(decoder.disasm(original,rva))
                if len(ins)!=3 or sum(i.size for i in ins)!=len(original):continue
                if any(i.mnemonic not in ('mov','xchg') or any(o.type!=cs.x86.X86_OP_REG for o in i.operands) for i in ins):continue
                widths={i.operands[0].size*8 for i in ins}
                if len(widths)<2:continue
                ops=[]
                for i in ins:
                    a,b=[i.reg_name(o.reg) for o in i.operands]
                    width=i.operands[0].size*8
                    ops.append(dict(operation=i.mnemonic,destination=a,source=b,width=width,mode=32,
                        hex=i.bytes.hex(),form='source_encoding',memory_access=False,implicit_LOCK=False))
                owners={G.ALIASES[n][0] for op in ops for n in (op['destination'],op['source'])}
                if 'esp' in owners or len(owners)>3:continue
                distance=min([max(a-(rva+len(original)),rva-b,0) for a,b in helper_positions[digest]] or [1<<32])
                windows.append(dict(project='Windows2000',image_sha256=digest,path=str(path),RVA=rva,
                    file_offset=pe.get_offset_from_rva(rva),old=original.hex(),instructions=ops,
                    widths=sorted(widths),helper_distance_bytes=distance if distance<1<<32 else None,
                    full_registers=sorted(owners),reachability='DECODED_ONLY',integration_certificate=None,certified_bytes=0))
        pe.close()
    groups=collections.defaultdict(list)
    for row in windows:groups[row['old']].append(row)
    order=sorted(groups,key=lambda key:(min(r['helper_distance_bytes'] if r['helper_distance_bytes'] is not None else 1<<32 for r in groups[key]),-len(groups[key]),key))
    results=[];processed=0;proofs=0;reused=0
    for code in order:
        rows=groups[code];original=rows[0]['instructions'];key=hashlib.sha256(bytes.fromhex(code)).hexdigest()
        previous_path=OUT/'corpus-groups'/f'{key}.json'
        previous=json.loads(previous_path.read_text()) if previous_path.exists() else None
        if previous and previous.get('semantic_model_sha256')==model_hash:
            for c in previous['candidates']:
                q=c['proof'];assert q['status']=='unsat'
                assert hashlib.sha256(Path(q['query']).read_bytes()).hexdigest()==q['sha256']
            results.append(dict(key=key,old=code,sites=len(rows),potential_bytes_each=previous['potential_bytes_each'],best_size=previous['best_size']))
            reused+=1
            continue
        if processed>=args.groups or time.perf_counter()-started>=args.seconds:continue
        seeds=[c['instructions'] for c in previous['candidates']] if previous else []
        owners=rows[0]['full_registers'];registers=sorted(n for n,(owner,w,s) in G.ALIASES.items() if owner in owners)
        result=L.search(original,registers,32,seeds=seeds,max_states=16000,beam=256,max_candidates=128)
        target=symbolic(code,32,z,cs)
        for candidate in result['candidates']:
            actual=symbolic(candidate['hex'],32,z,cs)
            candidate['proof']=proof('real-mixed-'+code+'-'+candidate['hex'],G.different(target,actual,z),z);proofs+=1
        result.update(old=code,sites=rows,best_size=min(c['bytes'] for c in result['candidates']),
            potential_bytes_each=len(code)//2-min(c['bytes'] for c in result['candidates']),
            integration_certificate=None,frequency=None,certified_bytes=0,CPU_measurements=None,
            prior_alternatives_preserved=len(seeds),semantic_model_sha256=model_hash)
        save('corpus-groups/'+key+'.json',result)
        results.append(dict(key=key,old=code,sites=len(rows),potential_bytes_each=result['potential_bytes_each'],best_size=result['best_size']))
        processed+=1
        print('Real mixed-width group',processed,'sites',len(rows),'potential bytes',result['potential_bytes_each'],flush=True)
    save('corpus-inventory.json',dict(images=images,windows=windows,skipped=skipped,unique_groups=len(groups),
        enumeration='Three adjacent MOV/XCHG register instructions, mixed widths, <=3 GPR owners, no ESP; PE USE32 executable-section matches only',
        not_code_reachability_proof=True))
    save('corpus-summary.json',dict(images_checked=len(images),decoded_windows=len(windows),unique_groups=len(groups),
        groups_searched_this_run=processed,groups_reused=reused,remaining_unsearched_this_run=len(order)-processed-reused,
        groups=results,proofs_this_run=proofs,seconds=time.perf_counter()-started,
        image_scan_skips=skipped,certified_bytes=0,ISO_or_disk_modified=False,
        note='Potential byte savings are per window; overlapping windows must not be summed. No cycles or integration grants.'))


if __name__=='__main__':main()
