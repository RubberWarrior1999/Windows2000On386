"""Read-only rooted context, exact byte identity and visible entry edges."""
import inspect,json
from pathlib import Path
import superopt_ssa_v55 as s
R=s.d.R;O=R/'reports/constant-fold-v56'
_PARENTS=None

def rooted_index(p,digest):
    global _PARENTS
    if _PARENTS is None:_PARENTS=s.v.parent_entries()
    code=inspect.getsource(s.v.static_index)
    code=code[:code.index('    linear = d.Cs')]+code[code.index('    relocs = []'):]
    code=code.replace("and ' ' not in args","and ' ' not in args and ':' not in args")
    ns=dict(s.v.__dict__);ns['parent_entries']=lambda:_PARENTS
    exec(compile(code,'v56-rooted-index','exec'),ns)
    return ns['static_index'](p,digest)

def direct(op,args):
    return int(args,16) if op.startswith(('j','call','loop')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']) else None

def main():
    O.mkdir(exist_ok=True)
    prior=json.loads((R/'reports/superopt-v55/real-catalog.json').read_text())['sites'];rows=[]
    for module,sites in [('ntoskrnl.exe',[0x153941,0x153946,0x15cb2]),('ntkrnlmp.exe',[0x158e75,0x158e7a]),('kernel32.dll',[317606,317730])]:
        source=next(x for x in prior if x['module']==module);raw=Path(source['source']).read_bytes();assert s.d.sha(raw)==source['source_sha256']
        p=s.d.pefile.PE(data=raw);graph,bad,meta,unknown,targets,relocs=rooted_index(p,source['source_sha256'])
        for at in sites:
            incoming=[]
            for pc,(n,op,args) in graph.items():
                target=direct(op,args)
                if target==at:incoming.append(dict(pc=pc,kind='DIRECT_'+op,assembly=op+' '+args))
                if pc+n==at and op not in ['jmp','ret','retf','iretd','iret','hlt','int3','ud2']:
                    incoming.append(dict(pc=pc,kind='FALLTHROUGH',assembly=op+' '+args))
            context=[dict(rva=pc,bytes=p.get_data(pc,n).hex(),assembly=op+' '+args) for pc,(n,op,args) in sorted(graph.items()) if at-72<=pc<at+100]
            row=dict(module=module,source=source['source'],source_sha256=source['source_sha256'],rva=at,file_offset=p.get_offset_from_rva(at),
                rooted=at in graph,ambiguous=at in bad,in_known_targets=at in targets,incoming=incoming,context=context,
                nearby_relocations=[x for x in relocs if at-20<=x<at+40],unknown_indirect_jump_count=len(unknown),
                all_indirect_entries_closed=False,production_promoted=False)
            rows.append(row)
            print(module,hex(at),'INCOMING',[(hex(x['pc']),x['assembly']) for x in incoming],flush=True)
            print('CONTEXT',[(hex(x['rva']),x['assembly']) for x in context],flush=True)
    s.v.dump(O/'target-contexts.json',dict(status='CONTEXTS_EXTRACTED_NOT_ADMISSION',sites=rows,ISO_changes=0))

if __name__=='__main__':main()
