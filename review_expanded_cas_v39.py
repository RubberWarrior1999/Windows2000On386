"""Bounded caller/extended-loop review. Discovery is never patch authority."""
import json,collections
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from audit_bit_cas_v37 import analyze
from capstone.x86_const import X86_OP_REG

R=d.R;O=R/'reports/cas-expanded-v39'


def main():
    discovery=json.loads((O/'discovery.json').read_text())
    prior=json.loads((R/'reports/bit-cas-v37/audit.json').read_text())
    existing={(r['sha256'],r['cas_rva'],r['start'],r['end']) for r in prior['all_reviews']}
    known_sites={(r['sha256'],r['cas_rva']) for r in prior['all_reviews']}
    extended=[];additional=[];cache={}
    for module in discovery['modules']:
        calls={c['rva']:c for c in module['calls']}
        for loop in module['long_loops']:
            if (module['sha256'],loop['cas_rva'],loop['start'],loop['end']) in existing:continue
            c=calls[loop['cas_rva']];providers={x[1].lower() for x in c['targets']}
            if len(providers)!=1:continue
            user='kernel32.dll' in providers
            a=analyze(loop['instructions'],loop['cas_rva'],True,user)
            if any(i['asm'].startswith(('ret','leave')) for i in loop['instructions']):
                disposition='Rejected as patch proof: enclosing linear window crosses a return/epilogue'
            elif a.get('barriers') or a.get('conditions'):disposition='Outer/control-dependent window, not a proved pure CAS retry'
            elif loop['cas_rva']==0xfc70:disposition='Bit-clear candidate, retains faulting stack-local comparator MOV; not applied'
            else:disposition='Requires full-state, aliasing and fault-context proof'
            extended.append(dict(module=module['module'],sha256=module['sha256'],source=module['source'],
                cas_rva=loop['cas_rva'],start=loop['start'],end=loop['end'],calls_inside=loop['calls_inside'],analysis=a,
                instructions=loop['instructions'],patch_authority=False,disposition=disposition,
                additional_CAS_site_not_just_window=(module['sha256'],loop['cas_rva']) not in known_sites))
        new=[c for c in module['calls'] if not c['present_in_prior_scan']]
        if not new:continue
        raw=Path(module['source']).read_bytes();assert d.sha(raw)==module['sha256'];p=d.pefile.PE(data=raw)
        fw,prev,direct,fixed,rel=b.index_image(p)
        for c in new:
            at=c['rva'];start=at
            for _ in range(12):
                if start not in prev:break
                start=prev[start]
            end=at
            for _ in range(16):
                if end not in fw:break
                end+=fw[end][0]
            context=[dict(rva=a,bytes=p.get_data(a,size).hex(),asm=op+' '+args) for a,(size,op,args) in fw.items() if start<=a<end]
            additional.append(dict(module=module['module'],source=module['source'],sha256=module['sha256'],**c,context=context,
                disposition='Retain CAS: unresolved reaching paths' if c['unresolved_reaching_paths_observed'] else
                            'Retain CAS: bounded target candidate, no enclosing proved CAS retry; conditional writes cannot become unconditional XCHG/BTS'))
    rp=next(r for r in discovery['modules'] if r['module']=='rpcrt4.dll')
    raw=Path(rp['source']).read_bytes();assert d.sha(raw)==rp['sha256'];p=d.pefile.PE(data=raw)
    fw,prev,direct,fixed,rel=b.index_image(p)
    def liveness(start,register):
        seen=set();results=[]
        def walk(at,depth):
            if depth>160 or len(seen)>1024:results.append(dict(at=at,kind='bounded_unknown'));return
            if at in seen:return
            seen.add(at)
            if at not in fw:results.append(dict(at=at,kind='decode_unknown'));return
            size,op,args=fw[at];i=next(d.MD.disasm(p.get_data(at,size),at))
            if op=='call':results.append(dict(at=at,kind='intervening_call_unknown',asm=op+' '+args));return
            if op.startswith('ret'):results.append(dict(at=at,kind='function_live_out'));return
            reads,writes=i.regs_access()
            readnames={b.FAMILIES.get(i.reg_name(r),(i.reg_name(r),0))[0] for r in reads}
            if register in readnames:results.append(dict(at=at,kind='read',asm=op+' '+args));return
            # Require a complete register overwrite, not AL/CL/DH writes.
            if any(i.reg_name(r)==register for r in writes):results.append(dict(at=at,kind='killed',asm=op+' '+args));return
            if op.startswith('j'):
                if not args.startswith('0x'):results.append(dict(at=at,kind='indirect_jump_unknown'));return
                walk(int(args,16),depth+1)
                if op=='jmp':return
            walk(at+size,depth+1)
        walk(start,0)
        return dict(all_paths_killed=bool(results) and all(r['kind']=='killed' for r in results),terminals=results,
                    warning='Normal-path bounded liveness only; a fault before overwrite can still expose old register values')
    callers=[]
    for helper,cas,operation,bit in ((0xd0e1,0xd0f2,'LOCK BTS',0),(0x15fca,0x15fdb,'LOCK BTR',2),(0x19733,0x19744,'LOCK BTR',1)):
        refs=[]
        for site in sorted(direct.get(helper,[])):
            size,op,args=fw[site]
            if op!='call':continue
            refs.append(dict(call_rva=site,post_call_register_liveness={reg:liveness(site+size,reg) for reg in ('eax','ecx','edx')},
                conditional_optimization='If return is dead, native LOCK OR/AND or BTS/BTR may be possible in a specialized caller path',
                unresolved='Full EDX/ECX state and original faults cannot be inferred from the CF result; not approved'))
        # Any relocated code pointer or export independently prevents a claim
        # that the direct call graph enumerates the complete runtime caller set.
        relocated_refs=[at for at in rel if int.from_bytes(p.get_data(at,4),'little')==p.OPTIONAL_HEADER.ImageBase+helper]
        callers.append(dict(helper_rva=helper,cas_rva=cas,operation=operation,bit=bit,direct_callers=refs,
            relocated_pointer_references=relocated_refs,exported=any(s.address==helper for s in p.DIRECTORY_ENTRY_EXPORT.symbols),
            patch_authority=False,reason='Original helper returns the whole old DWORD. Caller specialization still needs complete register/flag/fault proof'))
    report=dict(status='REVIEWED_WITH_EXCLUSIONS',additional_indirect_candidates=len(additional),
        unresolved_reaching_path_candidates=sum(r['unresolved_reaching_paths_observed'] for r in additional),
        bounded_candidates_without_observed_unknown_paths=sum(not r['unresolved_reaching_paths_observed'] for r in additional),
        additional_calls=additional,new_extended_windows=len(extended),extended_loop_reviews=extended,
        extended_algebraic_candidates=sum(bool(r['analysis'].get('operation')) for r in extended),
        additional_algebraic_site_count=len({(x['sha256'],x['cas_rva']) for x in extended if x['additional_CAS_site_not_just_window'] and x['analysis'].get('operation')}),
        rpcrt4_source=rp['source'],rpcrt4_sha256=rp['sha256'],rpcrt4_helpers=callers,
        dynamic_resolution_evidence=[dict(module=r['module'],strings=r['dynamic_name_strings'],references=r['dynamic_code_references'],warning=r['dynamic_warning'])
                                     for r in discovery['modules'] if r['dynamic_code_references']],
        limits=discovery['limits'],vm_modified=False,iso_modified=False)
    (O/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('additional_indirect_candidates','unresolved_reaching_path_candidates','bounded_candidates_without_observed_unknown_paths','new_extended_windows','extended_algebraic_candidates')},indent=2))
    print('RPCRT4 callers',sum(len(r['direct_callers']) for r in callers),flush=True)


if __name__=='__main__':main()
