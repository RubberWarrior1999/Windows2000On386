"""Exact-image review of native atomics and imported Interlocked operations.

Static call candidates are not execution evidence. Register-import aliases are
tracked only inside a basic block; unknown indirect calls remain unresolved.
"""
import json,collections,struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
import dead_xadd_analysis as dead
from audit_native_atomics_386 import sources
R=d.R;OUT=R/'reports/interlocked-v34'
TARGETS={'csrsrv.dll','kernel32.dll','ntdll.dll','rpcrt4.dll','msvcrt.dll'}

def images():
    found={}
    inv=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())
    for x in inv['modules']:
        path=Path(x['binary'])
        if path.is_file():found.setdefault(x['sha256'],(x['name'],path))
    for sha,g in sources().items():
        for value in g['paths']:
            path=Path(value)
            if path.is_file() and d.sha(path.read_bytes())==sha:found.setdefault(sha,(g['module'],path));break
    for path in (R/'expanded/v14-stage').glob('*.dll'):
        found.setdefault(d.sha(path.read_bytes()),(path.name,path))
    return found

def scan(name,path,digest):
    raw=path.read_bytes();assert d.sha(raw)==digest;p=d.pefile.PE(data=raw)
    base=p.OPTIONAL_HEADER.ImageBase
    imports={i.address:dict(name=i.name.decode(),dll=ds.dll.decode(),iat_rva=i.address-base)
        for ds in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for i in ds.imports if i.name and i.name.startswith(b'Interlocked')}
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.skipdata=True
    ins=[]
    for sec in p.sections:
        if sec.Characteristics&0x20000000:ins.extend(md.disasm_lite(sec.get_data(),sec.VirtualAddress))
    direct=[];calls=[];loads=[];aliases={};native=collections.Counter()
    for n,(at,size,op,args) in enumerate(ins):
        first=op.removeprefix('lock ')
        if op.startswith('lock ') or (first=='xchg' and 'ptr [' in args):native[op]+=1
        if first in ('xadd','cmpxchg'):
            direct.append(dict(rva=at,bytes=p.get_data(at,size).hex(),asm=op+' '+args))
        key=None
        if op in ('mov','call','jmp') and '[0x' in args:
            try:value=int(args.split('[0x')[1].split(']')[0],16)
            except ValueError:value=-1
            if value in imports:key=imports[value]
        if op=='mov':
            reg=args.split(',')[0]
            if key:aliases[reg]=key;loads.append(dict(rva=at,register=reg,**key))
            else:aliases.pop(reg,None)
        if op in ('call','jmp'):
            key=key or aliases.get(args)
            if key:
                row=dict(rva=at,size=size,bytes=p.get_data(at,size).hex(),asm=op+' '+args,**key,
                    context=[dict(rva=a,bytes=p.get_data(a,s).hex(),asm=o+' '+v) for a,s,o,v in ins[max(0,n-12):n+12]])
                if key['name']=='InterlockedIncrement' and op=='call':
                    row['discarded_result_proof']=dead.strict_proof(p,dict(rva=at,size=size,source_register='eax'))
                loops=[]
                if key['name']=='InterlockedCompareExchange' and op=='call':
                    for a,s,o,v in ins[n+1:n+22]:
                        if o.startswith('ret') or o=='call':break
                        if o.startswith('j') and v.startswith('0x'):
                            target=int(v,16)
                            if at-512<=target<=at:
                                seq=[dict(rva=x,bytes=p.get_data(x,y).hex(),asm=z+' '+w) for x,y,z,w in ins if target<=x<=a]
                                loops.append(dict(start=target,end=a+s,instructions=seq))
                row['retry_windows']=loops;calls.append(row)
            if op=='jmp':aliases={}
            else:
                for reg in ('eax','ecx','edx'):aliases.pop(reg,None)
        elif op.startswith(('j','ret','int','loop')):aliases={}
        elif op!='mov':
            dst=args.split(',')[0]
            if dst in aliases:aliases.pop(dst,None)
    exports=[dict(name=e.name.decode(),rva=e.address,forwarder=e.forwarder.decode() if e.forwarder else None)
        for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if e.name and b'InterlockedExchange' in e.name]
    return dict(module=name,source=str(path),sha256=digest,base=base,imports=list(imports.values()),import_loads=loads,
        calls=calls,exports=exports,direct_instructions=direct,native_operations=dict(native))

def increment_plans(row):
    """XADD +/-1 followed by INC/DEC: preserve complete ADD flags, not INC's CF.

    The following register-only trace must erase the returned value before any
    potential synchronous fault. An input immediate and exact bytes prove the
    +/-1 source; no assumption about a volatile register across CALL is used.
    """
    p=d.pefile.PE(row['source']);fwd,prev,targets,fixed,rel=b.index_image(p);selected=[];rejected=[]
    for site in row['direct_instructions']:
        at=site['rva'];i=next(d.MD.disasm(p.get_data(at,15),at));op=i.mnemonic.removeprefix('lock ')
        if op!='xadd':continue
        reason=None
        try:
            args=[b.operand(i,o) for o in i.operands]
            assert args[0]['kind']=='mem' and args[0]['width']==4 and args[1]['kind']=='reg' and args[1]['width']==4
            src=args[1]['family'];following=next(d.MD.disasm(p.get_data(at+i.size,15),at+i.size))
            assert following.mnemonic in ('inc','dec') and following.op_str==src
            delta=1 if following.mnemonic=='inc' else 0xffffffff
            expected=None;cursor=at;prefix=[]
            for _ in range(4):
                cursor=prev.get(cursor);assert cursor is not None
                before=next(d.MD.disasm(p.get_data(cursor,15),cursor));prefix.insert(0,before)
                if before.mnemonic=='mov' and before.op_str.startswith(src+', '):
                    assert before.operands[1].type==d.X86_OP_IMM and before.operands[1].imm&0xffffffff==delta
                    expected=cursor;break
                reads,writes=before.regs_access()
                assert src not in {dead.family(before.reg_name(v)) for v in writes}
                assert before.mnemonic=='mov'
            assert expected is not None
            end=following.address+following.size
            assert not any(expected<t<end for t in fixed)
            assert not any(expected<t<end and any(not expected<=a<end for a in origins) for t,origins in targets.items())
            proof=dead.strict_proof(p,dict(rva=following.address,size=following.size,source_register=src))
            assert proof['proved'],'Live result or potential fault before discard'
            assert at&~4095==(end-1)&~4095 and expected&~4095==at&~4095
            off=1 if i.bytes[0]==0xf0 else 0;segment=0x36 if args[0]['base'] in ('esp','ebp') else 0x3e
            if delta==0xffffffff:
                # DEC recomputes AF as subtraction, while CF still comes from
                # XADD(-1). SUB 1 + CMC reproduces both; ADD -1 alone does not.
                assert args[0]['base']=='ecx' and not args[0]['index'] and args[0]['disp']==0 and len(i.bytes)==4 and off==1
                new=d.asm('lock sub dword ptr [ecx],1; cmc',at)
            else:new=bytes(i.bytes[:off])+bytes([segment,1])+bytes(i.bytes[off+2:])+b'\x90'*following.size
            assert len(new)==end-at
            guards=[]
            for node in [*prefix,*[next(d.MD.disasm(bytes.fromhex(v['bytes']),v['rva'])) for v in proof['instructions']]]:
                guards.append(dict(rva=node.address,window_bytes=node.bytes.hex(),relocations=[r for r in rel if node.address<=r and r+4<=node.address+node.size],original_base=row['base']))
            selected.append(dict(rva=at,window_bytes=p.get_data(at,end-at).hex(),replacement_bytes=new.hex(),window_size=end-at,
                original_base=row['base'],relocations=[r for r in rel if at<=r and r+4<=end],extra_guards=guards,
                kind='discarded_incdec',delta=delta,source_register=src,memory=args[0],proof=proof))
        except (AssertionError,ValueError,StopIteration) as ex:reason=str(ex) or 'Not a validated +/-1 discarded-result pattern'
        if reason:rejected.append(dict(rva=at,reason=reason))
    return selected,rejected

def main():
    OUT.mkdir(exist_ok=True);rows=[];summaries=[];count=0
    import sys
    if '--core-only' in sys.argv:
        path=OUT/'audit.json';r=json.loads(path.read_text())
        for row in r['core_modules']:
            assert d.sha(Path(row['source']).read_bytes())==row['sha256']
            row['increment_plans'],row['increment_exclusions']=increment_plans(row)
            print(row['module'],'core revalidated',len(row['increment_plans']),flush=True)
        path.write_text(json.dumps(r,indent=2)+'\n');return
    for digest,(name,path) in images().items():
        p=d.pefile.PE(str(path),fast_load=True)
        # Skip disassembly of images that have neither Interlocked imports nor
        # a requested core module. Import directory inspection is inexpensive.
        p.parse_data_directories(directories=[1,0])
        relevant=name.lower() in TARGETS or any(i.name and i.name.startswith(b'Interlocked') for ds in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for i in ds.imports)
        exchange_exports=[e for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if e.name and b'InterlockedExchange' in e.name]
        if not relevant and not exchange_exports:continue
        row=scan(name,path,digest);count+=1
        if name.lower() in TARGETS:
            row['increment_plans'],row['increment_exclusions']=increment_plans(row);rows.append(row)
        summaries.append(dict(module=name,sha256=digest,source=str(path),calls=row['calls'],import_loads=row['import_loads'],exports=row['exports']))
        if count%25==0:print('Images inspected',count,flush=True)
    loops=json.loads((R/'reports/native-atomic-opportunities/loop-review.json').read_text())
    r=dict(status='PASS',core_modules=rows,all_import_images=summaries,images_inspected=count,
        direct_cas_windows_reviewed=loops['loop_candidates'],kernel_loop_policy='Existing validated direct generic CAS backend retained; only separately proved whole-loop transformations are additions',
        alias_limit='Only intra-basic-block register aliases; unresolved function pointers/dynamic GetProcAddress calls are not claimed covered',
        claim='Static candidates only; no assertion that each site executed or that hidden indirect paths do not exist',vm_modified=False)
    (OUT/'audit.json').write_text(json.dumps(r,indent=2)+'\n')
    for row in rows:
        print(row['module'],row['sha256'][:12],'direct',len(row['direct_instructions']),'calls',len(row['calls']),'discarded inc/dec',len(row['increment_plans']),flush=True)
    print('DONE images',count,flush=True)
if __name__=='__main__':main()
