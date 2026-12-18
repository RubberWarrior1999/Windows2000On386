"""Prove instruction boundaries and static reachability for new call rewrites.

Roots are PE entry/export points and relocated executable pointers. Follow
direct branches/calls; do not guess unknown indirect destinations. This is
static evidence, not a claim that every function executes during installation.
"""
import json,collections,copy,struct
from pathlib import Path
import direct_386_backend as d
R=d.R;OUT=R/'reports/user-atomics-v35'

def reachable(p):
    image=p.get_memory_mapped_image();base=p.OPTIONAL_HEADER.ImageBase
    ranges=[(s.VirtualAddress,s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in p.sections if s.Characteristics&0x20000000]
    def code(at):return any(lo<=at<hi for lo,hi in ranges)
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for entry in block.entries:
            if entry.type==3 and entry.rva+4<=len(image):
                value=struct.unpack_from('<I',image,entry.rva)[0]-base
                if code(value):roots.add(value)
    roots={x for x in roots if code(x)};todo=list(roots);seen={};targets=set(roots);limit=1500000
    while todo:
        at=todo.pop()
        if at in seen or not code(at):continue
        i=next(d.MD.disasm(image[at:at+15],at),None)
        if i is None or not i.id:continue
        seen[at]=i.size
        assert len(seen)<limit,'Reachability bound exceeded'
        op=i.mnemonic
        if op.startswith(('ret','iret','int')) or op in ('ud2','hlt'):continue
        if op=='call' or op.startswith(('j','loop')):
            if i.operands and i.operands[0].type==d.X86_OP_IMM:
                target=i.operands[0].imm;targets.add(target)
                if code(target):todo.append(target)
            if op=='jmp':continue
        todo.append(at+i.size)
    return seen,targets,roots

def main():
    audit=json.loads((OUT/'audit.json').read_text());assert audit['status']=='PASS';parent=json.loads((R/'installer-v34/interlocked.json').read_text())
    bysha={x['sha256']:x for x in audit['modules']}
    # Carry the 15 existing RPCRT4 calls into the guarded v35 helper generator;
    # all other v34 sites are inherited separately when their module is rebuilt.
    for mod in parent['modules']:
        row=bysha.get(mod['original_sha256'])
        if row is None:continue
        for plan in mod['selected']:
            if plan['kind']!='imported_increment_discarded' or any(p['rva']==plan['rva'] for p in row['plans']):continue
            row['plans'].append(dict(kind='imported_discarded',operation='InterlockedIncrement',rva=plan['rva'],window_size=6,window_bytes=plan['window_bytes'],
                iat_rva=plan['import_guards'][0]['iat_rva'],proof=plan['proof'],inherited=True))
    rows=[];excluded=[];count=0
    for row in audit['modules']:
        if not row['plans']:continue
        source=Path(row['source']);assert d.sha(source.read_bytes())==row['sha256'];p=d.pefile.PE(str(source));seen,targets,roots=reachable(p)
        selected=[]
        for plan in row['plans']:
            at=plan['rva'];why=None
            if at not in seen:why='No path from known loader/export/relocated-code roots; indirect targets not guessed'
            elif any(at<t<at+plan['window_size'] for t in targets):why='Known control-flow target inside the bytes to replace'
            elif plan['kind']=='imported_discarded' and seen[at]!=6:why='Reachable decoder boundary is not the original six-byte CALL'
            if why:excluded.append(dict(module=row['module'],sha256=row['sha256'],rva=at,operation=plan['operation'],reason=why));continue
            plan['control_flow_evidence']='Reached from PE entry/export/relocated executable pointer roots; no interior known branch target'
            selected.append(plan)
        if selected:rows.append(dict(row,plans=selected,reachable_instructions=len(seen),roots=len(roots)))
        count+=1
        if count%25==0:print('CFG images',count,'sites admitted',sum(len(x['plans']) for x in rows),flush=True)
    result=dict(status='PASS',modules=rows,excluded=excluded,source_audit=str(OUT/'audit.json'),source_audit_sha256=d.sha((OUT/'audit.json').read_bytes()),
        approved_sites=sum(len(r['plans']) for r in rows),new_sites=sum(not p.get('inherited') for r in rows for p in r['plans']),
        approved_modules=len(rows),by_operation=dict(collections.Counter(p['operation'] for r in rows for p in r['plans'])),
        scope='Static exact-source reachability, boundaries and strict all-path liveness. Unknown indirect entry points remain a limitation; no live execution claim.',vm_modified=False)
    (OUT/'validated.json').write_text(json.dumps(result,indent=2)+'\n');print('VALIDATED',result['approved_sites'],'in',result['approved_modules'],'new',result['new_sites'],result['by_operation'],flush=True)
if __name__=='__main__':main()
