"""Retrospective inventory: decoded memory-XCHG replacements, not byte hits."""
import json,collections
from pathlib import Path
import direct_386_backend as d
from audit_equivalent_encodings_v42 import rows
R=d.R;O=R/'reports/exchange-v44'

def main():
    O.mkdir(exist_ok=True);result=[];source=list(rows());m=json.loads((R/'installer-v43/encodings.json').read_text());replaced={x['source_sha256'] for x in m['modules']}
    source=[x for x in source if x['sha256'] not in replaced]+m['modules']
    for row in source:
        helpers={x['rva']:x for x in row.get('helpers',[])}
        for plan in row.get('selected',[]):
            bodies=[]
            for key in ('replacement_bytes','thunk_bytes'):
                if plan.get(key):bodies.append((key,plan.get('thunk_rva',plan['rva']) if key=='thunk_bytes' else plan['rva'],bytes.fromhex(plan[key])))
            old=bytes.fromhex(plan.get('window_bytes',plan.get('bytes','')));decoded_old=[i.mnemonic+' '+i.op_str for i in d.MD.disasm(old,plan['rva'])]
            operation=plan.get('operation',plan.get('kind',plan.get('op','')));memory_xchg=[]
            for key,at,body in bodies:
                for i in d.MD.disasm(body,at):
                    if i.mnemonic.removeprefix('lock ')=='xchg' and any(o.type==d.X86_OP_MEM for o in i.operands):memory_xchg.append(dict(kind=key,rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
            callhelpers=[]
            for h in row.get('helpers',[]):
                if h.get('operation')=='InterlockedExchange':callhelpers.append(h)
            exchange=('exchange' in str(operation).lower() or 'xchg' in str(plan.get('native_operation','')).lower() or any('cmpxchg' in op for op in decoded_old))
            if not exchange or not memory_xchg:continue
            result.append(dict(module=row['module'],sha256=row['sha256'],path=row['path'],site_rva=plan['rva'],operation=operation,
                original_bytes=old.hex(),original_asm=decoded_old,memory_xchg=memory_xchg,plan=plan,
                strict_context_status='KERNEL32_REGRESSION_REQUIRED' if row['module']=='kernel32.dll' else 'RETROSPECTIVE_REVIEW_REQUIRED',
                unchanged_by_selector_compaction=True))
        # Imported-exchange helpers are recorded even when the operation's
        # name is held at the shared helper rather than at its calling plan.
        for h in row.get('helpers',[]):
            if h.get('operation')!='InterlockedExchange':continue
            sites=[]
            for plan in row.get('selected',[]):
                raw=bytes.fromhex(plan.get('replacement_bytes',''))
                if any(i.mnemonic in ('call','jmp') and i.operands[0].type==d.X86_OP_IMM and i.operands[0].imm==h['rva'] for i in d.MD.disasm(raw,plan['rva'])):sites.append(plan['rva'])
            result.append(dict(module=row['module'],sha256=row['sha256'],path=row['path'],shared_helper=h,sites=sites,strict_context_status='IMPORTED_EXCHANGE_FAULT_CONTEXT_REVIEW_REQUIRED'))
    supplemental=[]
    for name in ('installer-v36/compareexchange.json','installer-v38/fltmgr-bts.json','installer-v39/fltmgr-native.json','installer-v40/fltmgr-indirect.json','installer-v41/graphics.json'):
        doc=json.loads((R/name).read_text());supplemental.append(dict(source=str(R/name),keys=list(doc),review_required=True))
    report=dict(status='RETROSPECTIVE_EXCHANGE_CATALOG',sites=result,supplemental=supplemental,total_records=len(result),
        no_originals_removed=True,UP_and_MP_variants_kept_distinct=True,decoded_instructions_only=True,
        uncertainty='An inventory is not a context-equivalence proof; guards, original fault PCs, static constants and fallback reconstruction remain per-site obligations')
    (O/'catalog.json').write_text(json.dumps(report,indent=2)+'\n');print('EXCHANGE RECORDS',len(result),flush=True)
    for r in result:print(r['module'],hex(r.get('site_rva',r.get('shared_helper',{}).get('rva',0))),r.get('operation','imported Exchange'),flush=True)
    for r in supplemental:print('SUPPLEMENT',Path(r['source']).name,r['keys'],flush=True)

if __name__=='__main__':main()
