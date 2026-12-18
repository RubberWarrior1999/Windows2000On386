"""Extend exact-source, strict discarded-result atomics to all user images.

Reuse v34's import inventory; hash-check every source before reusing a proof.
No memory/call/unknown-op ABI guesses are permitted before the EAX overwrite.
"""
import json,collections,copy
from pathlib import Path
import direct_386_backend as d
import dead_xadd_analysis as dead
from audit_interlocked_v34 import increment_plans
R=d.R;OUT=R/'reports/user-atomics-v35'
OPS={'InterlockedIncrement','InterlockedDecrement','InterlockedExchangeAdd'}

def main():
    OUT.mkdir(exist_ok=True);inventory=json.loads((R/'reports/interlocked-v34/audit.json').read_text());native=json.loads((R/'reports/native-atomic-opportunities/audit.json').read_text())
    parent=json.loads((R/'installer-v34/interlocked.json').read_text());existing=collections.defaultdict(list)
    for row in parent['modules']:
        for p in row['selected']:existing[row['original_sha256']].append((p['rva'],p['rva']+p['window_size']))
    kernel=json.loads((R/'installer-v34/ntoskrnl.exe.manifest.json').read_text());known_user={x['module']['sha256'] for x in kernel['items'] if x.get('domain')=='user'}
    protected={x['module']['sha256'] for x in kernel['items'] if x.get('domain')=='user' and x.get('header_guard')}
    rows={};exclusions=[];counts=collections.Counter();scanned=0
    def getrow(name,source,sha):
        if sha in rows:return rows[sha]
        path=Path(source);raw=path.read_bytes();assert d.sha(raw)==sha;p=d.pefile.PE(data=raw)
        user=(p.OPTIONAL_HEADER.Subsystem in (2,3) or sha in known_user) and not name.lower().endswith('.sys')
        if not user:return None
        reasons=[]
        if name.lower() in ('ntdll.dll','kernel32.dll'):reasons.append('Shared implementation already optimized; keep the existing NTDLL CPU-mode identity')
        if sha in protected:reasons.append('Existing kernel #UD catalog checks this exact PE header; no identity guard is weakened')
        if p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size:reasons.append('TLS callbacks can publish code before DllMain; no safe earlier initialization hook proved')
        if p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size:reasons.append('Embedded signature requires separate explicit treatment')
        if p.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size:reasons.append('Managed image entry hook not validated')
        row=dict(module=name,source=str(path),sha256=sha,base=p.OPTIONAL_HEADER.ImageBase,subsystem=p.OPTIONAL_HEADER.Subsystem,
            dll=bool(p.FILE_HEADER.Characteristics&0x2000),existing_ranges=existing[sha],plans=[],rejected=[],module_exclusions=reasons)
        rows[sha]=row;return row
    for prior in inventory['all_import_images']:
        row=getrow(prior['module'],prior['source'],prior['sha256'])
        if row is None:continue
        scanned+=1;p=d.pefile.PE(row['source']);assert d.sha(Path(row['source']).read_bytes())==row['sha256']
        for call in prior['calls']:
            if call['dll'].lower()!='kernel32.dll':continue
            counts[call['name']]+=1
            if call['name'] not in OPS:continue
            at=call['rva'];reason=None
            if row['module_exclusions']:reason='; '.join(row['module_exclusions'])
            elif call['size']!=6 or not call['bytes'].startswith('ff15') or not call['asm'].startswith('call '):reason='Not a six-byte direct IAT CALL; preserve register aliases/tail calls'
            if reason:row['rejected'].append(dict(rva=at,operation=call['name'],reason=reason));continue
            assert p.get_data(at,6).hex()==call['bytes']
            proof=call.get('discarded_result_proof') if call['name']=='InterlockedIncrement' else None
            if proof is None:proof=dead.strict_proof(p,dict(rva=at,size=6,source_register='eax'))
            if not proof['proved']:
                row['rejected'].append(dict(rva=at,operation=call['name'],reason='Return value live, escape or potential fault before complete overwrite',proof=proof));continue
            rel=[e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3 and at<=e.rva<at+6]
            if rel!=[at+2]:row['rejected'].append(dict(rva=at,operation=call['name'],reason='IAT operand does not have the expected full HIGHLOW relocation'));continue
            row['plans'].append(dict(kind='imported_discarded',operation=call['name'],rva=at,window_size=6,window_bytes=call['bytes'],iat_rva=call['iat_rva'],proof=proof,
                inherited=any(lo<at+call['size'] and hi>at for lo,hi in row['existing_ranges'])))
        if scanned%50==0:print('User import images',scanned,'approved calls',sum(len(x['plans']) for x in rows.values()),flush=True)
    # Existing exact compatibility catalog: examine inline +/-1 sequences in
    # other DLLs too, rather than assuming imports capture every atomic site.
    for module in native['xadd_modules']:
        if module['mode']!='user':continue
        row=getrow(module['module'],module['source'],module['sha256'])
        if row is None or row['module_exclusions']:continue
        sites=[x for x in module['xadd'] if x['validated']]
        if not sites:continue
        temp=dict(row,direct_instructions=[dict(rva=x['rva'],bytes=x['bytes'],asm='') for x in sites])
        plans,rejected=increment_plans(temp)
        for p in plans:
            if any(lo<p['rva']+p['window_size'] and hi>p['rva'] for lo,hi in row['existing_ranges']):continue
            p['operation']='inline_inc' if p['delta']==1 else 'inline_dec';row['plans'].append(p)
        row['rejected']+=rejected
    result=dict(status='PASS',iteration=35,user_images_verified=len(rows),import_images_verified=scanned,static_import_counts=dict(counts),
        modules=list(rows.values()),approved_by_operation=dict(collections.Counter(p['operation'] for row in rows.values() for p in row['plans'])),
        approved_modules=sum(bool(x['plans']) for x in rows.values()),approved_sites=sum(len(x['plans']) for x in rows.values()),
        scope='User PE images, including known native user processes; exact source hashes, strict all-path result liveness; current media matching is a separate required step',
        exchange='Calls to KERNEL32!InterlockedExchange already use v34 shared XCHG selection. No duplicate local replacement is needed to remove #UD there.',
        exclusions='No generic CAS, live-result INC/DEC/ExchangeAdd, stack/call ABI guess, unproved TLS hook or PE-header guard bypass',vm_modified=False)
    (OUT/'audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print('APPROVED',result['approved_sites'],'in',result['approved_modules'],'images',result['approved_by_operation'],flush=True)
if __name__=='__main__':main()
