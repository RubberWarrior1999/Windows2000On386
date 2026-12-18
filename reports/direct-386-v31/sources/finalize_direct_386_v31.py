"""Finish two dead-output XADD sites using a preserved predecessor prefix."""
import json,copy,shutil
from pathlib import Path
import direct_386_backend as d
import dead_xadd_analysis as dead
import rewrite_blocks_386 as blocks
from pe_append_386 import Image,kernel_initializer

def main():
    source=d.R/'installer-v30';out=d.R/'installer-v31';assert not out.exists();out.mkdir();(out/'drivers').mkdir()
    report=json.loads((source/'direct-drivers.json').read_text());report['iteration']=31
    for row in report['modules']:
        if not row.get('path'):continue
        original=Path(row['path']);raw=original.read_bytes();assert d.sha(raw)==row['sha256']
        target=out/'drivers'/original.name
        if row['module']=='nwlnkspx.sys':
            p=d.pefile.PE(str(d.R/'expanded'/row['source_path']));image=Image(raw)
            for site in (0x6b57,0x6cab):
                audit=next(x for x in row['native_add_audit'] if x['rva']==site);assert audit['proof']['proved'] and not audit['applied']
                previous=next(x for x in row['selected'] if site in x.get('optimized_instruction_rvas',[]))
                item=dict(rva=site,size=4,bytes=p.get_data(site,4).hex(),op='xadd',source_register='eax',memory={})
                forbidden=[(x['rva'],x['rva']+x.get('patch_size',x['window_size'])) for x in row['selected'] if x is not previous]
                plan=dead.make_plan(p,item,audit['proof'],forbidden,start=previous['rva'])
                at=image.start+d.align(len(image.blob),16);code=blocks.compile_block(plan,at);assert image.add(code,16)==at
                plan.update(thunk_rva=at,thunk_bytes=code.hex());row['selected'][row['selected'].index(previous)]=plan
                audit.update(applied=True,implementation='Native ADD using a proved predecessor window; external following entry preserved')
                audit['previous_placement_rejection']=audit.pop('placement_rejection')
            flags=image.reserve(len(row['selected']),16);at=image.start+d.align(len(image.blob),16)
            code=kernel_initializer(row['selected'],at,cpu_count_iat=row['cpu_count_iat'],resume=row['original_entry_rva'],flags_rva=flags)
            assert image.add(code,16)==at;raw=image.finish(entry=at);q=d.pefile.PE(data=raw)
            row.update(sha256=d.sha(raw),checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage,entry_rva=at,flags_rva=flags)
        target.write_bytes(raw);row['path']=str(target)
    (out/'direct-drivers.json').write_text(json.dumps(report,indent=2)+'\n')
    for name in ('ntdll.dll','user-bswap.json'):
        if name.endswith('.json'):
            m=json.loads((source/name).read_text());m['path']=str(out/'ntdll.dll');(out/name).write_text(json.dumps(m,indent=2)+'\n')
        else:shutil.copyfile(source/name,out/name)
    proofs=[dict(module=row['module'],sha256=row['original_sha256'],sites=row.get('native_add_audit',[])) for row in report['modules']]
    (d.R/'reports/iteration31-xadd-proofs.json').write_text(json.dumps(proofs,indent=2)+'\n')
    print('Native ADD applied',sum(x['applied'] for row in report['modules'] for x in row.get('native_add_audit',[])),flush=True)

if __name__=='__main__':main()
