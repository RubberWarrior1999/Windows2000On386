"""NE known-entry LEA/MOV discovery; relocation pointers are not code roots."""
import inspect,json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
import lea_mov_v52 as lm
sys.path.insert(0,str(NT4))
import lea_preconditions_v27 as prior
import audit_operand_prefixes_v48 as inv
O=lm.O
def main():
    source=inspect.getsource(prior.ne_graph)
    needle="if target:roots[target[0]].add(target[1]);q['internal_target']=target"
    assert needle in source
    source=source.replace(needle,"if target:q['internal_target']=target")
    ns=dict(prior.__dict__);exec(compile(source,'v52-NE-entry-only-graph','exec'),ns)
    rows=json.loads((inv.O/'sources.json').read_text())['legacy'];images=[];sites=[];address=[]
    for row in rows:
        if row.get('missing'):continue
        raw=v.Path(row['path']).read_bytes();parts,kind=inv.parts(raw,True)
        if kind!='NE':continue
        graph=ns['ne_graph'](raw);name=row['module'];count=0
        for seg,g in graph['graphs'].items():
            mode=g['segment']['mode'];ins=g['instructions'];unknown=g['unresolved_jumps']
            for pc,i in ins.items():
                if i.mnemonic!='lea':continue
                count+=1;blob=bytes(i.bytes)
                if 0x67 in i.prefix:
                    address.append(dict(module=name,source=row['path'],segment=seg,offset=pc,mode=mode,bytes=blob.hex(),asm=prior.text(i),rooted_known_entry=True,approved=False))
                m=i.operands[1].mem;absolute=not m.base and not m.index
                simple=(bool(m.base)^bool(m.index)) and m.disp==0 and (not m.index or m.scale==1)
                if not absolute and not simple:continue
                if any(x not in [0,0x66,0x67] for x in i.prefix):continue
                accepted=[]
                for new in lm.alternatives(blob,mode):
                    ni=next(lm.decoder(mode).disasm(new,0))
                    if absolute and ni.operands[1].type!=v.d.X86_OP_IMM:continue
                    if simple:
                        if ni.operands[1].type!=v.d.X86_OP_REG:continue
                        src=i.reg_name(m.base or m.index);destsrc=ni.reg_name(ni.operands[1].reg)
                        if src.removeprefix('e')!=destsrc.removeprefix('e'):continue
                    result=lm.prove(blob,new,mode)
                    if result['result']=='unsat':result.pop('query');accepted.append(result)
                if accepted:
                    sites.append(dict(module=name,source=row['path'],sha256=v.d.sha(raw),segment=seg,offset=pc,mode=mode,
                        bytes=blob.hex(),asm=prior.text(i),alternatives=accepted,rooted_code=True,
                        unresolved_segment_jumps=len(unknown),production_approved=False,
                        blockers=['NE runtime descriptor and aliases not proved','All indirect/far entries and reference overlaps not closed','No concrete default16 PIT/debugger fixture for this site']))
        images.append(dict(module=name,sha256=v.d.sha(raw),known_entry_count=graph['entry_count'],rooted_LEA=count,
            internal_relocation_targets_not_used_as_code_roots=True))
        print('LEGACY LEA',name,count,flush=True)
    v.dump(O/'legacy.json',dict(status='KNOWN_NE_ENTRY_RESEARCH_NOT_INTEGRATION',modules=images,sites=sites,
        rooted_LEA67=address,production_approved=0,
        other_legacy='LE/DOS/COM inventory is separate; initial layout is not a real/V86/protected runtime code proof. No replacement applied.',
        ISO_changes=0,bytes_recovered=0))
    print('NE COMPLETE',len(images),len(sites),'LEA67',len(address),flush=True)
if __name__=='__main__':main()
