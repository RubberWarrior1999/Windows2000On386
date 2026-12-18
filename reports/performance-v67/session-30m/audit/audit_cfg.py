"""Read-only CFG and collision index for original W2K images; no reachability inferred from raw patterns."""
from audit_ram import *
import re,bisect
cs=dependency('capstone')
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
detail=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);detail.detail=True
OPS={'xadd','cmpxchg','cmpxchg8b','bswap','invlpg','cpuid','rdtsc','rdmsr','wrmsr','rdpmc','sysenter','sysexit','invd','wbinvd','ud2'}
PREFIX=set(bytes.fromhex('f06667262e363e6465f2f3'))
def family(mn):
    name=mn.split()[-1]
    return 'cmovcc' if name.startswith('cmov') else name if name in OPS else None
def add(C,key):C[key]=C.get(key,0)+1
def examine(filename,raw,manifest,active):
    p=pefile.PE(data=raw,fast_load=True)
    p.parse_data_directories(directories=[0,5])
    sections=[(s.VirtualAddress,s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData),s.Name.rstrip(b'\0').decode(),bool(s.Characteristics&0x20000000)) for s in p.sections]
    buf=p.get_memory_mapped_image()
    relocs={e.rva+k for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3 for k in range(4)}
    dirs=[(d.VirtualAddress,d.VirtualAddress+d.Size,i) for i,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if i!=4 and d.Size and d.VirtualAddress]
    end=lambda a: next((e for s,e,n,exe in sections if exe and s<=a<e),None)
    starts={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{s.address for s in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not s.forwarder and s.address}
    todo=list(sorted(starts));visited=set();counts=collections.Counter();owners=collections.defaultdict(set);lt=collections.defaultdict(set);roots={};misc=[]
    signatures={}
    for s,e,name,exe in sections:
        for m in re.finditer(b'\x0f',buf[s:e]):
            a=s+m.start()
            if a+2>e:continue
            i=next(md.disasm_lite(buf[a:min(e,a+15)],a,count=1),None)
            if not i or not family(i[2]):continue
            fam=family(i[2]);size=i[1]
            signatures[a]=dict(module=filename,rva=a,section=name,exec_section=exe,family=fam,raw=buf[a:a+size].hex(),reloc_overlap=bool(relocs.intersection(range(a,a+size))),directory=next((no for lo,hi,no in dirs if lo<=a<hi),None))
    while todo:
        pos=todo.pop()
        if pos in visited:continue
        limit=end(pos)
        if not limit:counts['noncode_targets']+=1;continue
        while pos<limit and pos not in visited:
            i=next(md.disasm_lite(buf[pos:min(pos+15,limit)],pos,count=1),None)
            if not i:counts['undecoded']+=1;break
            a,n,mn,ops=i
            visited.add(a);raw_i=buf[a:a+n];kind=family(mn)
            if b'\x0f' in raw_i:
                for t in range(a,a+n):
                    if t not in signatures:continue
                    if kind==signatures[t]['family'] and all(x in PREFIX for x in buf[a:t]):
                        roots[t]=dict(start=a,asm=mn+' '+ops,bytes=raw_i.hex())
                    else:
                        z=next(detail.disasm(raw_i,a));off=t-a
                        owner='imm' if z.imm_offset<=off<z.imm_offset+z.imm_size else 'disp' if z.disp_offset<=off<z.disp_offset+z.disp_size else 'modrm' if z.modrm_offset==off and off else 'interior'
                        owners[t].add((a,raw_i.hex(),mn+' '+ops,owner))
            op=mn.split()[-1]
            if op in ('call','lcall','ljmp') or op.startswith(('j','loop')):
                if ops.startswith('0x'):
                    target=int(ops,16)
                    if target not in visited:todo.append(target)
                else:counts['indirect_or_other_control']+=1
                if op in ('jmp','ljmp'):break
            if op.startswith(('ret','iret')) or op in ('ud2','ud0','hlt','int3','sysenter','sysexit'):break
            pos+=n
    # Manifest aliases e.g. LOCK and its +1 unprefixed form belong to a single 0F signature.
    for i in manifest:
        op=bytes.fromhex(i['bytes']);a=i['rva']+op.find(b'\x0f')
        if a in signatures and signatures[a]['family']==i['op']:lt[a].add(i['rva'])
    peactive=pe(active)
    for a,row in signatures.items():
        q=row['directory']
        if a in roots:row['root']=roots[a]
        if a in owners:row['owners']=sorted(owners[a])
        row['manifest_rvas']=sorted(lt[a])
        if a in roots and a in owners:cl='conflict'
        elif a in roots:cl='direct_CFG'
        elif a in owners:cl='operand_'+next(iter(sorted(owners[a])))[-1]
        elif q is not None:cl='directory_'+str(q)
        elif not row['exec_section']:cl='non_executable_section'
        elif row['reloc_overlap']:cl='relocated_data_candidate'
        else:cl='unresolved'
        row['class']=cl
        try:row['installed_at_0F']=peactive.get_data(a,len(row['raw'])//2).hex()
        except pefile.PEFormatError:row['installed_at_0F']=None
        if a in roots:
            r=roots[a]
            try:row['installed_whole']=peactive.get_data(r['start'],len(r['bytes'])//2).hex()
            except pefile.PEFormatError:row['installed_whole']=None
    rows=list(signatures.values())
    return dict(roots_total=len(starts),visited=len(visited),unresolved_branches=dict(counts),raw_count=len(rows),classes=dict(collections.Counter(r['class'] for r in rows)),by_family={family_:dict(collections.Counter(r['class'] for r in rows if r['family']==family_)) for family_ in sorted({r['family'] for r in rows})},manifest_entries=len(manifest),manifest_unique_0F=sum(bool(r['manifest_rvas']) for r in rows),manifest_entries_mapped=sum(len(r['manifest_rvas']) for r in rows),sites=rows)
if __name__=='__main__':
    assert __debug__
    mf=load('installer-v41/ntoskrnl.exe.manifest.json');inst=disk();results={}
    for name in ['ntoskrnl.exe','kernel32.dll','ntdll.dll','hal.dll','win32k.sys','autochk.exe']:
        original=load('expanded/'+name)
        active=inst['V66KRNL.EXE' if name=='ntoskrnl.exe' else name.upper()]
        entries=[i for i in mf['items'] if i.get('module_name','ntoskrnl.exe')==name]
        res=examine(name,original,entries,active)
        print(name,res['visited'],res['raw_count'],res['classes'],res['manifest_entries'],res['manifest_unique_0F'],res['manifest_entries_mapped'],flush=True)
        results[name]=res
    save('cfg.json',dict(inputs=H,modules=results,capstone=cs.__version__,pefile=pefile.__version__))
