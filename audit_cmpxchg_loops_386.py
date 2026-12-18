"""Find short natural CAS loops and classify arithmetic vs pointer updates.

Candidate discovery is broader than immediate JNE: inspect subsequent branches,
including inverted success branches followed by an unconditional back edge.
No pattern replacement is authorized without complete register/flag liveness.
"""
import json,collections,struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b

def main():
    inventory=json.loads((d.R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
    sources={m['sha256']:dict(module=m['name'],path=m['binary'],sites=[s for s in m['sites'] if s['op']=='cmpxchg'],mode='kernel' if m['native_subsystem'] and not m['name'].endswith('.exe') else 'user') for m in inventory}
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        raw=(d.R/'expanded'/name).read_bytes();manifest=json.loads((d.R/'installer-v31'/(name+'.manifest.json')).read_text())
        sources[d.sha(raw)]=dict(module=name,path=str(d.R/'expanded'/name),sites=[s for s in manifest['items'] if s.get('domain','kernel')=='kernel' and s['op']=='cmpxchg'],mode='kernel')
    rows=[];candidates=0;modules=0
    for digest,mod in sources.items():
        if not mod['sites']:continue
        modules+=1;raw=Path(mod['path']).read_bytes();assert d.sha(raw)==digest;p=d.pefile.PE(data=raw)
        seen=set()
        for site in mod['sites']:
            cmp=next(d.MD.disasm(p.get_data(site['rva'],15),site['rva']),None)
            if cmp is None or cmp.mnemonic.removeprefix('lock ')!='cmpxchg' or cmp.bytes.hex()!=site['bytes']:continue
            candidates+=1
            for branch in d.MD.disasm(p.get_data(cmp.address+cmp.size,48),cmp.address+cmp.size):
                if branch.address-cmp.address>40 or branch.mnemonic in ('ret','call'):break
                if not branch.mnemonic.startswith('j') or not branch.operands or branch.operands[0].type!=d.X86_OP_IMM:continue
                target=branch.operands[0].imm
                if not(cmp.address-128<=target<=cmp.address):continue
                key=(cmp.address,target,branch.address)
                if key in seen:continue
                seen.add(key);ins=list(d.MD.disasm(p.get_data(target,branch.address+branch.size-target),target))
                if not any(i.address==cmp.address and i.bytes==cmp.bytes for i in ins):continue
                arithmetic=[i for i in ins if i.mnemonic in ('inc','dec','add','sub','lea')]
                if not arithmetic:continue
                rows.append(dict(module=mod['module'],mode=mod['mode'],sha256=digest,source=mod['path'],cmp_rva=cmp.address,
                                 loop_start=target,loop_end=branch.address+branch.size,branch=branch.mnemonic,
                                 evidence=site.get('evidence','Validated kernel execution catalog'),
                                 instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in ins],
                                 after=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in d.MD.disasm(p.get_data(branch.address+branch.size,32),branch.address+branch.size)],
                                 applied=False,reason='Arithmetic presence is insufficient: validate that the desired value is old +/- delta, all retry edges, memory identity, returned registers, and exit flags'))
        if modules%25==0:print('modules',modules,'CMPXCHG',candidates,'loops',len(rows),flush=True)
    report=dict(status='PASS',images_with_cmpxchg=modules,cmpxchg_candidates_examined=candidates,arithmetic_loop_candidates=len(rows),loops=rows,
                vm_modified=False,policy='No blind CAS-to-INC/DEC/ADD conversion; retain flags, return values, retry semantics and exact-image guards')
    (d.R/'reports/cmpxchg-arithmetic-loop-audit.json').write_text(json.dumps(report,indent=2)+'\n');print('DONE',modules,candidates,len(rows),flush=True)
if __name__=='__main__':main()
