"""Whole-corpus arithmetic run/window discovery without a LEA requirement."""
import collections,gzip,heapq,json,time
from pathlib import Path
import direct_386_backend as d
import audit_operand_prefixes_v48 as inv
import legacy_prefix_sources_v49 as legacy
from capstone import CS_MODE_16
O=d.R/'reports/superopt-v55'
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','neg','imul','mul','shl','sal','shr','sar','shld','shrd','rol','ror','and','or','xor','not','cmp','test'}
def main():
    src=json.loads((inv.O/'sources.json').read_text());extra=json.loads((d.R/'reports/address-prefix-v49/legacy-inventory.json').read_text())
    rows=[dict(r,legacy=False) for r in src['PE_modules']]+[dict(r,legacy=True) for r in src['legacy'] if not r.get('missing')]
    rows += [dict(module=r['module'],path=r['source'],sha256=r['sha256'],legacy=True) for r in extra['modules'] if r.get('report')]
    seen=set();modules=[];counts=collections.Counter();ops=collections.Counter();decoded=0;begin=time.monotonic();serial=0
    with gzip.open(O/'all-image-examples.jsonl.gz','wt',encoding='utf-8') as output:
        for row in rows:
            raw=Path(row['path']).read_bytes();sha=d.sha(raw)
            if sha in seen:continue
            seen.add(sha);parts,kind=legacy.extra_parts(raw,row['legacy']);local=collections.Counter();heap=[];longest=0
            for sec in parts:
                md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if sec['default_bits']==32 else CS_MODE_16);md.skipdata=True;run=[]
                def flush():
                    nonlocal run,serial,longest
                    n=len(run);longest=max(longest,n)
                    if n>=3:
                        for width in range(3,17):counts[str(width)]+=max(0,n-width+1);local[str(width)]+=max(0,n-width+1)
                        starts={0,max(0,n-16)}
                        starts.update(max(0,k-2) for k,x in enumerate(run) if x[2] in ['mul','imul','shld','shrd'])
                        for start in sorted(starts)[:16]:
                            for width in [3,5,8,16,32]:
                                if start+width>n:continue
                                window=run[start:start+width];mnemonics=[x[2] for x in window]
                                score=mnemonics.count('mul')*120+mnemonics.count('imul')*100+sum(x in ['shld','shrd'] for x in mnemonics)*20+width
                                at=window[0][0];end=window[-1][0]+window[-1][1];serial+=1
                                example=dict(segment=sec['name'],start=at,mode=sec['default_bits'],instructions=width,
                                    bytes=sec['raw'][at-sec['address']:end-sec['address']].hex(),assembly=[x[2]+' '+x[3] for x in window],
                                    priority='Static multiply/length score; runtime frequency unknown',authority='LINEAR_ONLY_NOT_EXECUTABLE_CODE_PROOF')
                                item=(score,serial,example)
                                if len(heap)<12:heapq.heappush(heap,item)
                                elif item[:2]>heap[0][:2]:heapq.heapreplace(heap,item)
                    run=[]
                for at,n,op,args in md.disasm_lite(sec['raw'],sec['address']):
                    if op!='.byte':decoded+=1
                    if op not in ALLOWED or op!='lea' and '[' in args:flush();continue
                    ops[op]+=1;run.append((at,n,op,args))
                flush()
            output.write(json.dumps(dict(module=row['module'],source=row['path'],sha256=sha,format=kind,
                examples=[item[2] for item in sorted(heap,reverse=True)]))+'\n')
            modules.append(dict(module=row['module'],sha256=sha,format=kind,windows_by_length=dict(local),longest_pure_decode_run=longest))
            if len(modules)%100==0:
                (O/'all-image-progress.json').write_text(json.dumps(dict(images=len(modules),decoded=decoded,elapsed_seconds=time.monotonic()-begin)))
                print('ALL ARITHMETIC',len(modules),decoded,round(time.monotonic()-begin),flush=True)
    (O/'all-image-inventory.json').write_text(json.dumps(dict(status='COMPLETE_LINEAR_ARITHMETIC_DISCOVERY_NOT_ADMISSION',
        unique_images=len(seen),formats=dict(collections.Counter(m['format'] for m in modules)),decoded_instructions=decoded,
        windows_by_length=dict(counts),arithmetic_instruction_counts=dict(ops),modules=modules,
        LEA_required=False,max_stored_examples_per_image=12,all_matching_run_windows_counted_analytically=True,
        basic_blocks='Linear pure runs are not CFG basic blocks; real code, branch boundaries and all entries need separate known-root proof.',
        legacy='File-layout default sizes only; real/V86/protected runtime descriptor authority is not presumed.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0,elapsed_seconds=time.monotonic()-begin),indent=2)+'\n')
    print('ALL ARITHMETIC COMPLETE',len(seen),decoded,flush=True)
if __name__=='__main__':main()
