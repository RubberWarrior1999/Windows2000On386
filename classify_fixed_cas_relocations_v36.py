"""Separate fixed scalar immediates from matching PE-relocated literals.

This conservative classification can label an unrelated equal-valued literal
as possibly relocated; it never certifies a relocated pointer as fixed scalar.
It supplements candidate discovery, not all-path data-flow equivalence.
"""
import collections,csv,json
from pathlib import Path
import direct_386_backend as d

R=d.R;O=R/'reports/fixed-cas-v36'


def main():
    m=json.loads((O/'review.json').read_text());cache={}
    def get(path,sha):
        if path not in cache:
            raw=Path(path).read_bytes();assert d.sha(raw)==sha;p=d.pefile.PE(data=raw)
            rel=[e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3]
            cache[path]=(p,rel)
        return cache[path]
    def annotate(row,path,sha):
        p,rel=get(path,sha);matches=[]
        for q in row['context']:
            n=len(bytes.fromhex(q['bytes']))
            assert p.get_data(q['rva'],n).hex()==q['bytes']
            for at in rel:
                if q['rva']<=at and at+4<=q['rva']+n and int.from_bytes(p.get_data(at,4),'little')==row['constant']:
                    matches.append(dict(instruction_rva=q['rva'],relocation_rva=at,bytes=q['bytes'],asm=q['asm']))
        row['matching_relocated_literals']=matches
        row['constant_kind']='possibly_relocated_address' if matches else 'local_scalar_constant'
        return row
    for row in m['candidates']:annotate(row,row['source'],row['sha256'])
    kernel=str(R/'expanded/ntoskrnl.exe');km=json.loads((R/'installer-v34/ntoskrnl.exe.manifest.json').read_text())
    for row in m['preexisting_constant_paths']:annotate(row,kernel,km['config']['sha'])
    m['preexisting_local_constant_kinds']=dict(collections.Counter(x['constant_kind'] for x in m['preexisting_constant_paths']))
    m['preexisting_fixed_scalar_histogram']=[dict(value=value,hex=f'0x{value:08x}',sites=n) for value,n in sorted(collections.Counter(x['constant'] for x in m['preexisting_constant_paths'] if x['constant_kind']=='local_scalar_constant').items())]
    m['candidate_constant_kinds']=dict(collections.Counter(x['constant_kind'] for x in m['candidates']))
    m['relocation_classification']='Matching relocated literals conservatively separated; a relocated module/code address is not a fixed numeric constant across load bases'
    (O/'review-with-relocations.json').write_text(json.dumps(m,indent=2)+'\n')
    with (O/'offsets-reviewed.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','mode','sha256','rva','desired','constant_kind','backward_windows','applied','review'])
        for x in m['candidates']:w.writerow([x['module'],x['mode'],x['sha256'],hex(x['rva']),x['constant_hex'],x['constant_kind'],len(x['retry_windows']),False,x['review']])
    print(json.dumps({k:m[k] for k in ('candidate_constant_kinds','preexisting_local_constant_kinds','preexisting_fixed_scalar_histogram')},indent=2),flush=True)


if __name__=='__main__':main()
