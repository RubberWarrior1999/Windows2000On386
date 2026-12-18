"""One exact, reproducible cache refinement: MOVSX/SSE MOVSD are not MOVS.

Run only after the initial reference scan finishes. Old cache files remain.
Every reused result is derived from a verified exact scanner revision and the
same image/snapshot/budget tuple. Other scanner edits require a fresh scan.
"""
import json,re
from pathlib import Path
from active_helpers_v58 import R,O,read,sha
from helper_closure_v59 import OUT,put
OLD="if 'movs' in ins.mnemonic or 'lods' in ins.mnemonic or 'cmps' in ins.mnemonic:"
NEW="if ins.mnemonic.split()[-1] in ['movsb','movsw','movsd','lodsb','lodsw','lodsd','cmpsb','cmpsw','cmpsd'] and not any(o.type==cs.x86.X86_OP_REG and ins.reg_name(o.reg).startswith('xmm') for o in ins.operands):"
def main():
    inventory=read(OUT/'inventory.json');scanner=R.parent/'superopt-shared-ssa-v58/reference_closure.py';source=scanner.read_bytes();text=source.decode();assert text.count(OLD)==1
    old_sha=sha(source);newtext=text.replace(OLD,NEW);new_sha=sha(newtext.encode());rows=[];runtime=read(O/'runtime-inventory.json');certs={c['disk_sha256']:c for c in runtime['results'] if c['contract']['CPU']=='am386-dx40'}
    for row in inventory['images']:
        c=certs[row['image_sha256']];budget=row['coverage']['effective']['budget'];args=[row['image_sha256'],c['effective_image_sha256'],c['loaded_image_sha256'],old_sha,budget]
        old_key=sha(json.dumps(args,sort_keys=True).encode());old=OUT/'references'/(old_key+'.json');assert old==Path(row['reference_cache']);d=read(old);removed=0
        for state in ['loaded','effective']:
            invalid=set()
            for op in d[state]['string_operations']:
                tokens=op['assembly'].split();mnemonic=tokens[1] if tokens[0] in ['rep','repe','repne'] else tokens[0]
                if mnemonic not in ['movsb','movsw','movsd','lodsb','lodsw','lodsd','cmpsb','cmpsw','cmpsd'] or re.search(r'\bxmm\d+\b',op['assembly']):invalid.add(op['rva'])
            removed+=len(invalid);d[state]['string_operations']=[op for op in d[state]['string_operations'] if op['rva'] not in invalid]
            d[state]['references']=[ref for ref in d[state]['references'] if not (ref['type']=='copy_source_possible' and ref['source_rva'] in invalid)]
        args[3]=new_sha;newkey=sha(json.dumps(args,sort_keys=True).encode());put('references/'+newkey+'.json',d)
        rows.append(dict(old=str(old),old_sha256=sha(old.read_bytes()),new=str(OUT/'references'/(newkey+'.json')),new_sha256=sha((OUT/'references'/(newkey+'.json')).read_bytes()),removed_nonstring_operations=removed))
    temporary=scanner.with_suffix('.v59.tmp');temporary.write_bytes(newtext.encode());temporary.replace(scanner)
    put('copy-cache-refinement.json',dict(old_scanner_sha256=old_sha,new_scanner_sha256=new_sha,exact_replacement=dict(old=OLD,new=NEW),rows=rows,all_other_reference_results_unchanged=True,old_cache_preserved=True))
    print('COPY REFINEMENT',len(rows),'images;',sum(r['removed_nonstring_operations'] for r in rows),'non-string observations removed',flush=True)
if __name__=='__main__':main()
