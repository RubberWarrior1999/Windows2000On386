"""Whole frozen corpus LEA-containing windows, explicitly linear discovery only."""
import collections,gzip,json,time
import direct_386_backend as d
import audit_operand_prefixes_v48 as inv
import legacy_prefix_sources_v49 as legacy
from capstone import CS_MODE_16
O=d.R/'reports/lea-sequences-v53'
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','shl','sal','shr','sar','imul','neg','and','or','xor','cmp','test','not'}
def main():
    src=json.loads((inv.O/'sources.json').read_text());extra=json.loads((d.R/'reports/address-prefix-v49/legacy-inventory.json').read_text())
    rows=[dict(r,legacy=False) for r in src['PE_modules']]+[dict(r,legacy=True) for r in src['legacy'] if not r.get('missing')]
    rows += [dict(module=r['module'],path=r['source'],sha256=r['sha256'],legacy=True) for r in extra['modules'] if r.get('report')]
    seen=set();summaries=[];pairs=collections.Counter();lengths=collections.Counter();decoded=0;begin=time.monotonic()
    with gzip.open(O/'linear-sequence-examples.jsonl.gz','wt',encoding='utf-8') as output:
        for n,row in enumerate(rows):
            raw=__import__('pathlib').Path(row['path']).read_bytes();sha=d.sha(raw)
            if sha in seen:continue
            seen.add(sha);parts,kind=legacy.extra_parts(raw,row['legacy']);local=collections.Counter();examples=[];picked=collections.Counter();inscount=0
            for sec in parts:
                md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if sec['default_bits']==32 else CS_MODE_16);md.skipdata=True;tail=[]
                for at,size,op,args in md.disasm_lite(sec['raw'],sec['address']):
                    if op=='.byte':tail=[];continue
                    decoded+=1;inscount+=1
                    if op not in ALLOWED or op!='lea' and '[' in args:tail=[];continue
                    tail.append((at,size,op,args));tail=tail[-5:]
                    for width in range(2,len(tail)+1):
                        window=tail[-width:]
                        if not any(x[2]=='lea' for x in window):continue
                        lengths[width]+=1;local[str(width)]+=1
                        family='+'.join(x[2] for x in window)
                        if width==2:pairs[family]+=1
                        if len(examples)>=64 or picked[family]>=1:continue
                        picked[family]+=1;start=window[0][0];offset=start-sec['address'];end=at+size-sec['address']
                        examples.append(dict(segment=sec['name'],start=start,mode=sec['default_bits'],family=family,
                            bytes=sec['raw'][offset:end].hex(),asm=[x[2]+' '+x[3] for x in window],
                            authority='LINEAR_DISCOVERY_NOT_ROOTED_CODE',production_approved=False))
            output.write(json.dumps(dict(module=row['module'],source=row['path'],sha256=sha,format=kind,examples=examples))+'\n')
            summaries.append(dict(module=row['module'],sha256=sha,format=kind,decoded_instructions=inscount,windows_by_length=dict(local),stored_examples=len(examples)))
            if len(summaries)%100==0:
                (O/'inventory-progress.json').write_text(json.dumps(dict(images=len(summaries),source_rows=len(rows),decoded=decoded,elapsed_seconds=time.monotonic()-begin)))
                print('SEQUENCE INVENTORY',len(summaries),decoded,round(time.monotonic()-begin),flush=True)
    (O/'inventory.json').write_text(json.dumps(dict(status='COMPLETE_LINEAR_DISCOVERY_NOT_SITE_APPROVAL',
        unique_images=len(seen),formats=dict(collections.Counter(r['format'] for r in summaries)),decoded_instructions=decoded,
        windows_by_length=dict(lengths),two_instruction_families=dict(pairs),modules=summaries,
        max_stored_examples_per_image=64,all_matching_windows_counted=True,
        code_authority='Separate known-entry/CFG proof required. Legacy initial mode is file-layout metadata, not a runtime descriptor or real/V86 proof.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0,elapsed_seconds=time.monotonic()-begin),indent=2)+'\n')
    print('GLOBAL SEQUENCE INVENTORY COMPLETE',len(seen),decoded,dict(lengths),flush=True)
if __name__=='__main__':main()
