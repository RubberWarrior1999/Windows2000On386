"""Merge full compatibility catalogs with the original image inventory.

Search arithmetic/bitwise CAS loops and native-ADD dead-result opportunities
in both user and kernel mode. Exact-image validation stays separate from a
byte-pattern candidate. No modification of a PE, ISO, or VM is performed.
"""
import json,collections
from pathlib import Path
import direct_386_backend as d
import dead_xadd_analysis as dead
from capstone.x86_const import X86_OP_IMM
R=d.R;OPS={'inc','dec','add','sub','and','or','xor','lea','not','neg','bts','btr','btc'}

def sources():
    inventory=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules'];groups={}
    for m in inventory:
        groups[m['sha256']]=dict(module=m['name'],mode='kernel' if m['native_subsystem'] and not m['name'].endswith('.exe') else 'user',
            paths=[m['binary']],sha256=m['sha256'],sites={s['rva']:dict(s,validated=False) for s in m['sites'] if s['op'] in ('cmpxchg','xadd')})
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        manifest=json.loads((R/'installer-v32'/(name+'.manifest.json')).read_text())
        for item in manifest['items']:
            if item['op'] not in ('xadd','cmpxchg'):continue
            domain=item.get('domain','kernel');digest=manifest['config']['sha'] if domain=='kernel' else item['module']['sha256']
            path=R/'expanded'/(name if domain=='kernel' else item['source_path']);mod=name if domain=='kernel' else item['module_name']
            g=groups.setdefault(digest,dict(module=mod,mode='user' if domain=='user' else 'kernel',paths=[],sha256=digest,sites={}))
            if str(path) not in g['paths']:g['paths'].append(str(path))
            g['sites'][item['rva']]=dict(item,validated=True,evidence='Validated exact compatibility catalog')
    return groups

def main():
    report=R/'reports/native-atomic-opportunities';report.mkdir(exist_ok=True);rows=[];loops=[];counts=collections.Counter();missing=[];done=0
    for digest,g in sources().items():
        if not g['sites']:continue
        path=next((Path(p) for p in g['paths'] if Path(p).is_file() and d.sha(Path(p).read_bytes())==digest),None)
        if path is None:missing.append(dict(module=g['module'],sha256=digest,paths=g['paths']));continue
        raw=path.read_bytes();p=d.pefile.PE(data=raw);done+=1;proofs=[];seen=set()
        for site in g['sites'].values():
            first=next(d.MD.disasm(p.get_data(site['rva'],15),site['rva']),None)
            if first is None or first.mnemonic.removeprefix('lock ')!=site['op'] or first.bytes.hex()!=site['bytes']:continue
            counts[g['mode']+'_'+site['op']]+=1
            if site['op']=='xadd':
                x=dict(site)
                try:
                    args=[dead.b.operand(first,o) for o in first.operands]
                    if len(args)!=2 or args[0]['kind']!='mem' or args[0]['width']!=4 or args[1]['kind']!='reg' or args[1]['width']!=4:raise ValueError('Not a 32-bit memory XADD')
                    x.update(source_register=args[1]['family'],memory=args[0],size=first.size);proof=dead.analyze(p,x)
                except ValueError as ex:proof=dict(proved=False,reasons=[str(ex)])
                proofs.append(dict(rva=site['rva'],bytes=site['bytes'],validated=site['validated'],proof=proof,
                    after=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in d.MD.disasm(p.get_data(first.address+first.size,30),first.address+first.size)]))
                continue
            for branch in d.MD.disasm(p.get_data(first.address+first.size,128),first.address+first.size):
                if branch.mnemonic in ('ret','retf','call') or branch.address-first.address>96:break
                if not branch.mnemonic.startswith('j') or not branch.operands or branch.operands[0].type!=X86_OP_IMM:continue
                target=branch.operands[0].imm
                if not(first.address-512<=target<=first.address):
                    if branch.mnemonic=='jmp':break
                    continue
                key=(first.address,target,branch.address)
                if key in seen:continue
                seen.add(key);ins=list(d.MD.disasm(p.get_data(target,branch.address+branch.size-target),target))
                if not any(i.address==first.address and i.bytes==first.bytes for i in ins):continue
                if any(i.mnemonic.startswith(('ret','int')) for i in ins):continue
                transforms=[i for i in ins if i.mnemonic in OPS]
                loops.append(dict(module=g['module'],mode=g['mode'],sha256=digest,source=str(path),cmp_rva=first.address,
                    start=target,end=branch.address+branch.size,validated=site['validated'],operators=sorted({i.mnemonic for i in transforms}),
                    candidate_kind='arithmetic_or_bitwise' if transforms else 'exchange_or_test',
                    instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in ins],
                    after=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in d.MD.disasm(p.get_data(branch.address+branch.size,48),branch.address+branch.size)]))
                if branch.mnemonic=='jmp':break
        if proofs:rows.append(dict(module=g['module'],mode=g['mode'],sha256=digest,source=str(path),xadd=proofs))
        if done%25==0:print('Exact images',done,'counts',dict(counts),'CAS loops',len(loops),flush=True)
    data=dict(status='PASS' if not missing else 'INCOMPLETE',images_verified=done,counts=dict(counts),missing_sources=missing,xadd_modules=rows,loops=loops,
       loop_search='Up to 512 bytes backward and 96 forward, including inverted success branches; arithmetic/bitwise transforms and pure exchange/test loops; RET/call boundaries rejected',
       user_mode_policy='No CLI/STI or kernel-only PTE probes; a native atomic replacement must retain result/flag/fault behavior and startup CPU selection',vm_modified=False)
    (report/'audit.json').write_text(json.dumps(data,indent=2)+'\n')
    print('DONE',done,dict(counts),'LOOPS',collections.Counter(x['mode'] for x in loops),'MISSING',len(missing),flush=True)
if __name__=='__main__':main()
