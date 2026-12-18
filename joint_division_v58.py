"""Rebind all-known-entry DIV/affine discovery to current local priority images."""
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha
from portable_division_audit_v57 import graphs
from ssa_division_v57x import discover
def main():
    inv=read(O/'inventory-activation.json');runtime=read(O/'runtime-inventory.json');active={r['disk_sha256']:r for r in runtime['results'] if r['contract']['CPU']=='am386-dx40'}
    selected=[r for r in inv['images'] if r['module'].lower() in ['ntoskrnl.exe','ntkrnlmp.exe','win32k.sys','gdi32.dll','ntdll.dll','msvcrt.dll']]
    selected.sort(key=lambda r:-active.get(r['sha256'],{}).get('installed_transfers',0));rows=[]
    for source in selected:
        path=Path(source['path']);assert sha(path.read_bytes())==source['sha256'];folder=O/'joint-DIV';folder.mkdir(exist_ok=True);target=folder/(source['sha256']+'.json')
        if target.exists():rows.append(read(target));continue
        gs,_=graphs(path);findings=[];analyses=[]
        for graph in gs:
            widths={i.operands[0].size*8 for i in graph['ins'].values() if i.mnemonic in ['div','idiv'] and i.operands[0].size in [2,4]}
            for width in sorted(widths):
                metadata,found=discover(graph,width);analyses.append(metadata);findings+=found
        result=dict(module=source['module'],source_sha256=source['sha256'],binary=str(path),active_helper_count=active.get(source['sha256'],{}).get('installed_transfers',0),
            activation_certificate=active.get(source['sha256'],{}).get('certificate_id'),analyses=analyses,discoveries=findings,
            shared_generator=str(R.parent/'superopt-shared-ssa-v58/temporary_ssa.py'),DIV_retained=True,all_indirect_entries_closed=False,integration_approved=False)
        target.write_text(__import__('json').dumps(result,indent=2));rows.append(result);save('joint-DIV-discovery.json',dict(images=rows,foreign_coordinates_imported=False));print('JOINT DIV',source['module'],len(findings),'discoveries',flush=True)
if __name__=='__main__':main()
