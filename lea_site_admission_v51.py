"""Conservative PE code/entry/metadata authority for every discovered LEA+67."""
import inspect,json
from pathlib import Path
import validate_boolean_candidates_v45 as v
O=v.R/'reports/lea16-address-v50'

def main():
    # A colon denotes a far pointer, not a near immediate target. Keep far
    # control transfers unresolved rather than trying to parse them as ints.
    source=inspect.getsource(v.static_index)
    source=source.replace("and ' ' not in args", "and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v51-far-pointer-safe-index','exec'),ns)
    rows=json.loads((O/'real-sites.json').read_text())['sites'];out=[]
    for sha in dict.fromkeys(x['sha256'] for x in rows if x['format']=='PE32'):
        group=[x for x in rows if x['sha256']==sha]
        p=v.d.pefile.PE(group[0]['source']);root,bad,data,unknown,targets,relocs=ns['static_index'](p,sha)
        for row in group:
            r=dict(row);at=r['rva'];end=at+len(bytes.fromhex(r['bytes']))
            r.update(rooted=at in root,ambiguous=at in bad,metadata_overlap=any(lo<end and hi>at for lo,hi in data),
                relocation_overlap=any(x<end and x+4>at for x in relocs),unknown_indirect_jumps=len(unknown),
                known_interior_entries=[x for x in targets if at<x<end],root_instruction=root.get(at),production_approval=False)
            out.append(r);print(r['module'],hex(at),r['rooted'],r['metadata_overlap'],r['relocation_overlap'],flush=True)
    v.dump(O/'site-admission.json',dict(status='STATIC_ADMISSION_ONLY',sites=out,admitted=0,
        policy='Only rooted instruction starts outside metadata/data and relocation bytes qualify. Unresolved indirect transfers never prove preconditions.'))

if __name__=='__main__':main()
