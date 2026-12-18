"""Additional Win2000 Boolean and BSWAP audit, exact-source lab plans only.

Discovery uses linear decoding, but every candidate must subsequently be in
independently rooted code. Unknown indirect entry points remain a deployment
barrier, not permission to replace a byte match. Checkpoints allow resumption.
"""
import json,gzip,collections,time,sys,bisect,functools
from pathlib import Path
import direct_386_backend as d
import boolean_algebra_v43 as q
from validate_arithmetic_candidates_v42 import authoritative_code
from audit_strength_v42 import flag_proof,forbidden_windows
from capstone.x86_const import X86_OP_MEM,X86_OP_REG
R=d.R;O=R/'reports/boolean-v43'
PRIORITY=('win32k.sys','vga.dll','videoprt.sys','vga.sys','gdi32.dll','user32.dll','ntdll.dll','tcpip.sys','afd.sys','ntoskrnl.exe','ntkrnlmp.exe','msvcrt.dll','kernel32.dll')

@functools.lru_cache(maxsize=50000)
def cached_proposals(raw):return q.proposals(q.decode(raw))

def dump(path,value):path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')

def source_rows():
    rows={x['sha256']:x for x in json.loads((R/'reports/strength-v42/exhaustive/current-media.json').read_text())['modules']}
    # v42 altered only four payloads; original image variants are retained as
    # comparison material, and marked explicitly rather than called current.
    m=json.loads((R/'installer-v42/encodings.json').read_text())
    for x in m['modules']:
        path=Path(x.get('path',x.get('output','')))
        if not path.is_file():
            options=list((R/'installer-v42').rglob(x['module']))
            options=[p for p in options if d.sha(p.read_bytes())==x['sha256']]
            if not options:raise ValueError(('Missing exact v42 payload',x['module'],x.keys()))
            path=options[0]
        rows[x['sha256']]=dict(module=x['module'],path=str(path),sha256=x['sha256'],current_v42_override=True)
    return sorted(rows.values(),key=lambda x:(PRIORITY.index(x['module']) if x['module'] in PRIORITY else 100,x['module'],x['sha256']))

def scan(row):
    path=Path(row['path']);raw=path.read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
    cut=min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')),default=p.OPTIONAL_HEADER.SizeOfImage)
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.skipdata=True
    fw={at:(n,op,args) for s in p.sections if s.Characteristics&0x20000000 and s.VirtualAddress<cut for at,n,op,args in md.disasm_lite(s.get_data()[:max(0,cut-s.VirtualAddress)],s.VirtualAddress) if op!='.byte'}
    proposals=[];counts=collections.Counter();swaps=[];groups=[];recent=[];run=[]
    for at,(n,op,args) in sorted(fw.items()):
        if op=='bswap':
            swaps.append(dict(rva=at,asm=op+' '+args,bytes=p.get_data(at,n).hex()))
            for old in reversed(recent):
                if at-old['rva']>64:break
                if args!=old['register']:continue
                middle=[];cursor=old['rva']+old['size'];barrier=None
                while cursor<at and len(middle)<12 and cursor in fw:
                    nn,oo,aa=fw[cursor];ii=next(d.MD.disasm(p.get_data(cursor,nn),cursor));middle.append(dict(rva=cursor,asm=oo+' '+aa,bytes=ii.bytes.hex()))
                    if oo.startswith(('j','call','ret','loop')):barrier='control-flow boundary';break
                    if any(a.type==X86_OP_MEM for a in ii.operands) and oo!='lea':barrier='memory exception exposes intermediate registers/flags';break
                    cursor+=nn
                groups.append(dict(first=old['rva'],second=at,register=args,middle=middle,preliminary_barrier=barrier or ('bounded/undecoded window' if cursor!=at else None),applied=False))
                break
            recent.append(dict(rva=at,size=n,register=args));recent=recent[-12:]
        if op.startswith(('j','call','ret','loop')):recent=[]
        if op not in q.OPS:
            run=[];continue
        ins=next(d.MD.disasm(p.get_data(at,n),at),None)
        if ins is None or any(a.type not in (d.X86_OP_REG,d.X86_OP_IMM) for a in ins.operands) or any(ins.reg_name(a.reg) not in q.FAMILIES or q.FAMILIES.get(ins.reg_name(a.reg),('',0))[0]=='esp' for a in ins.operands if a.type==d.X86_OP_REG) or any(x not in (0,0x66) for x in ins.prefix):run=[];continue
        counts['register_boolean_instructions']+=1
        if run and run[-1].address+run[-1].size!=at:run=[]
        run.append(ins);run=run[-5:]
        if op not in ('and','or','xor','not','test','cmp','bswap','bt','bts','btr','btc'):continue
        for width in range(2,len(run)+1):
            window=run[-width:]
            # Bound expensive symbolic deletion to related destination/operand
            # families. MOV aliases are retained in the symbolic input state.
            names=[x.op_str.split(',')[0] for x in window]
            if len(set(names))==len(names):continue
            if sum(x.mnemonic in ('and','or','xor','not','test','cmp','bswap','bt','bts','btr','btc') for x in window)<2:continue
            old=b''.join(bytes(x.bytes) for x in window)
            for alt in cached_proposals(old):
                proposals.append(dict(rva=window[0].address,end=at+n,old_bytes=old.hex(),old_asm=[q.instruction_text(x) for x in window],**alt))
    if not proposals and not swaps:return dict(module=row['module'],sha256=row['sha256'],source=str(path),counts=dict(counts),candidates=[],bswap=[],bswap_groups=[])
    rooted,bad,data,unknown,edges=authoritative_code(p,row['sha256']);targets={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    # Only non-fallthrough targets are protected; ordinary sequential PCs do
    # not create artificial shared entries.
    targets=set()
    for at,(_,op,args) in rooted.items():
        if op.startswith(('j','call','loop')) and args.startswith('0x'):
            try:targets.add(int(args,16))
            except ValueError:pass
    targets.add(p.OPTIONAL_HEADER.AddressOfEntryPoint)
    targets.update(x.address for x in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder)
    reloc=[]
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type:
                reloc.append(e.rva)
                target=int.from_bytes(p.get_data(e.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                if 0<=target<p.OPTIONAL_HEADER.SizeOfImage:targets.add(target)
    reloc.sort();protected=forbidden_windows(row['module']);records=[];seen=set()
    for c in proposals:
        key=(c['rva'],c['end'],c['new_bytes'])
        if key in seen:continue
        seen.add(key);at,end=c['rva'],c['end'];why=[]
        cursor=at
        while cursor<end and cursor in rooted:cursor+=rooted[cursor][0]
        if cursor!=end:why.append('not an authoritative, continuous ordinary-code window')
        if any(at<=x<end for x in bad):why.append('ambiguous code boundary')
        if any(at<x<end for x in targets):why.append('interior direct/relocated/exported entry')
        if reloc[bisect.bisect_right(reloc,at-4):bisect.bisect_left(reloc,end)]:why.append('instruction relocation requires a separate rewrite proof')
        if any(at<hi and end>lo for lo,hi in protected):why.append('overlaps existing runtime patch/proof window')
        if at//4096!=(end-1)//4096:why.append('intermediate instruction-fetch page boundary')
        fp=flag_proof(p,rooted,end,set(c['proof']['flags_requiring_kill']),at&~4095)
        if not fp['proved']:why.append('changed/undefined flags observed or fault before definite overwrite')
        c.update(reasons=why,flag_proof=fp,status='SYMBOLIC_LOCAL_PLAN_LAYOUT_PENDING' if not why else 'REJECTED',applied=False,
            intermediate_exception_contract='No data-memory, stack, privileged or LOCK operations in rewrite; same code page; flat Windows CS required. Debug/single-step instruction contexts are not silently equated.',
            unknown_indirect_entries=bool(unknown),deployment_requires_loader_and_exception_layout_validation=True)
        records.append(c)
    for s in swaps:s['authoritative_code']=s['rva'] in rooted and s['rva'] not in bad
    for g in groups:g['authoritative_endpoints']=g['first'] in rooted and g['second'] in rooted
    counts.update(candidates=len(records),local_plans=sum(not c['reasons'] for c in records),rejected=sum(bool(c['reasons']) for c in records),bswap=len(swaps),bswap_pairs=len(groups))
    return dict(module=row['module'],sha256=row['sha256'],source=str(path),counts=dict(counts),candidates=records,bswap=swaps,bswap_groups=groups,
                unknown_indirect_edges=len(unknown),ordinary_decoded_instructions=len(rooted))

def main():
    O.mkdir(exist_ok=True);(O/'images').mkdir(exist_ok=True);rows=source_rows();start=time.monotonic();results=[]
    limit=int(sys.argv[sys.argv.index('--limit')+1]) if '--limit' in sys.argv else len(rows)
    for index,row in enumerate(rows[:limit]):
        dest=O/'images'/(row['sha256']+'.json.gz')
        if dest.exists():
            with gzip.open(dest,'rt',encoding='utf-8') as f:r=json.load(f)
        else:
            r=scan(row)
            with gzip.open(dest,'wt',encoding='utf-8') as f:json.dump(r,f,separators=(',',':'))
        results.append(dict(module=row['module'],sha256=row['sha256'],source=row['path'],report=str(dest),**r['counts']))
        if index<25 or index%25==0:print(index+1,'/',len(rows),row['module'],dict(r['counts']),flush=True)
        if index%25==0:dump(O/'progress.json',dict(images_completed=index+1,total=len(rows),elapsed_seconds=time.monotonic()-start,results=results))
    counts=collections.Counter()
    for r in results:counts.update({k:v for k,v in r.items() if isinstance(v,int)})
    dump(O/'audit.json',dict(status='BOUNDED_SYMBOLIC_AUDIT_NOT_INSTALLED',images_scanned=len(results),images_available=len(rows),counts=dict(counts),modules=results,
        maximum_register_window_instructions=5,no_memory_or_LOCK_rewrites=True,all_revisions_preserved=True,production_bytes_changed=0,
        search_not_an_exhaustive_equivalence_decision_for_all_possible_programs=True,profile_measurements_pending=True,elapsed_seconds=time.monotonic()-start))
    print('FINAL',len(results),dict(counts),flush=True)

if __name__=='__main__':main()
