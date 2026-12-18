"""Independent rooted scan catches LEAs missed by section-linear alignment.

No indirect target is invented. A candidate found here is still unapproved.
"""
import inspect,json,time
import validate_boolean_candidates_v45 as v
O=v.R/'reports/lea32-address-v51'
def main():
    source=inspect.getsource(v.static_index)
    source=source[:source.index('    linear = d.Cs')]+source[source.index('    relocs = []'):]
    source=source.replace("and ' ' not in args", "and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v51-rooted-without-linear-census','exec'),ns)
    rows=json.loads((v.R/'reports/operand-prefix-v48/sources.json').read_text())['PE_modules']
    results=[];sites=[];begin=time.monotonic()
    for n,row in enumerate(rows):
        raw=v.Path(row['path']).read_bytes();assert v.d.sha(raw)==row['sha256']
        p=v.d.pefile.PE(data=raw,fast_load=True)
        p.parse_data_directories(directories=[0,1,5])
        roots,bad,data,unknown,targets,relocs=ns['static_index'](p,row['sha256'])
        found=[]
        for at,(size,op,args) in roots.items():
            if op!='lea':continue
            blob=p.get_data(at,size);i=next(v.d.MD.disasm(blob,at))
            if 0x67 not in i.prefix:continue
            found.append(dict(module=row['module'],sha256=row['sha256'],source=row['path'],rva=at,
                bytes=blob.hex(),asm=i.mnemonic+' '+i.op_str,operand_width=i.operands[0].size*8,
                ambiguous=at in bad,relocation_overlap=any(x<at+size and x+4>at for x in relocs),
                unresolved_indirect_jumps=len(unknown),all_entry_preconditions_proved=False,production_approval=False))
        sites.extend(found)
        results.append(dict(module=row['module'],sha256=row['sha256'],rooted_instruction_count=len(roots),
            ambiguous_starts=len(bad),unresolved_indirect_jumps=len(unknown),LEA67=len(found)))
        if n%50==0 or found:
            print('ROOTED',n+1,'/',len(rows),'sites',len(sites),'elapsed',round(time.monotonic()-begin),flush=True)
            v.dump(O/'rooted-progress.json',dict(completed=n+1,total=len(rows),sites=sites,modules=results))
    v.dump(O/'rooted-scan.json',dict(status='COMPLETE_KNOWN_ROOT_SCAN_NOT_INDIRECT_CLOSURE',
        modules=results,sites=sites,rooted_LEA67=len(sites),
        root_authority='PE entry, nonforwarded exports, prior verified initializer resumes; direct near control flow. PE metadata excluded. Existing .386 payload regions require independent entry manifests and are excluded by this inherited scanner.',
        unresolved_control_flow_policy='No arbitrary address is treated as code. Unresolved indirect jumps prevent all-entry production approval.',
        elapsed_seconds=time.monotonic()-begin,production_approved=0,ISO_changes=0))
    print('ROOTED COMPLETE',len(rows),len(sites),flush=True)
if __name__=='__main__':main()
