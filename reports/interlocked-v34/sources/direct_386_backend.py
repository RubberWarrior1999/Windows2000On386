"""Conservative, boot-selected privileged fast paths. No live guest mutation.

Short instructions need whole-instruction detours. Only audited instruction
sites and non-faulting register-only suffixes are movable. A memory fast-path
miss restores the ORIGINAL detour window, then executes it with original state:
the existing #UD/#PF machinery keeps the original fault PC and stack. That site
stays on the slow path until the image is loaded again. This is deliberately
different from moving a faulting instruction to an unrecognizable code cave.
"""
from pathlib import Path
import sys, json, struct, hashlib, collections

R = Path(__file__).resolve().parent
sys.path[:0] = [str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
from keystone import Ks, KS_ARCH_X86, KS_MODE_32

FLAGS = 0x8d5
SAVED = dict(edi=0, esi=4, ebp=8, esp=12, ebx=16, edx=20, ecx=24, eax=28)
MD = Cs(CS_ARCH_X86, CS_MODE_32); MD.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def align(n, a): return (n+a-1)//a*a
def asm(text, rva): return bytes(Ks(KS_ARCH_X86, KS_MODE_32).asm(text, addr=rva)[0])
def jump(at, target, n=5):
    assert n >= 5
    return b'\xe9' + struct.pack('<I', (target-at-5)&0xffffffff) + b'\x90'*(n-5)

def code_boundaries(p):
    """A conservative veto, not a claim to recover all indirect branch targets.

    All direct targets plus exported/entry points and relocated code pointers
    are protected. Indirect destinations without relocations remain a static
    analysis limitation, recorded in the build report and requiring boot tests.
    """
    cached=getattr(p,'_direct_boundary_cache',None)
    if cached is not None:return cached
    targets = {p.OPTIONAL_HEADER.AddressOfEntryPoint}
    targets.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    for sec in p.sections:
        if not sec.Characteristics & 0x20000000: continue
        for i in md.disasm(sec.get_data(),sec.VirtualAddress):
            if i.id and (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL)):
                if i.operands and i.operands[0].type == X86_OP_IMM:
                    targets.add(i.operands[0].imm)
    reloc=[]
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if not e.type: continue
            assert e.type == 3, 'Unsupported relocation kind'
            reloc.append(e.rva)
            value=int.from_bytes(p.get_data(e.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
            if 0<=value<p.OPTIONAL_HEADER.SizeOfImage: targets.add(value)
    p._direct_boundary_cache=(targets,reloc)
    return targets,reloc

def select(p, items, forbidden=()):
    targets,reloc=code_boundaries(p); selected=[];excluded=[];occupied=[]
    for x in sorted(items,key=lambda x:x['rva']):
        at=x['rva'];reason=None;window=[];n=0
        if x['op'] not in ('xadd','cmpxchg','bswap'):
            reason='Keep native CX8 capability dispatch / existing instruction handler'
        else:
            for i in MD.disasm(p.get_data(at,32),at):
                if not n:
                    if i.bytes.hex()!=x['bytes'] or i.mnemonic.removeprefix('lock ')!=x['op']:
                        reason='Decoded instruction differs from validated catalog';break
                else:
                    if (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL) or i.group(CS_GRP_RET)
                        or i.mnemonic not in ('mov','lea','add','sub','and','or','xor','test','cmp','inc','dec','nop')
                        or any(t.type==X86_OP_MEM and i.mnemonic!='lea' for t in i.operands)
                        or any(t.type==X86_OP_REG and i.reg_name(t.reg) in ('esp','ss','cs','ds','es','fs','gs') for t in i.operands)):
                        reason='No five-byte detour without moving a faulting/control/stack instruction';break
                window.append(i);n+=i.size
                if n>=5:break
            if not reason and n<5:reason='Insufficient whole instruction bytes'
            if not reason and (at&4095)+n>4096:reason='Detour window crosses code page'
            if not reason and any(at<t<at+n for t in targets):reason='Known entry/branch target inside detour'
            if not reason and any(t<at+n and t+4>at for t in reloc):reason='Relocation overlaps detour'
            if not reason and any(at<b and at+n>a for a,b in occupied+list(forbidden)):reason='Overlapping detour or existing patch'
            if not reason and any(d.VirtualAddress and d.Size and at<d.VirtualAddress+d.Size and at+n>d.VirtualAddress for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4):
                reason='Detour overlaps PE directory data'
        if reason:excluded.append(dict(rva=at,op=x['op'],reason=reason));continue
        occupied.append((at,at+n))
        selected.append(dict(x,window_bytes=p.get_data(at,n).hex(),window_size=n,
                             suffix_bytes=p.get_data(at+x['size'],n-x['size']).hex(),
                             suffix_asm=[i.mnemonic+' '+i.op_str for i in window[1:]]))
    return selected,excluded

def restore_instructions(original, at, base='ebx'):
    a=[];o=0
    while o<len(original):
        n=4 if len(original)-o>=4 else 2 if len(original)-o>=2 else 1
        a.append(f'mov { {1:"byte",2:"word",4:"dword"}[n] } ptr [{base}+{at+o}],{int.from_bytes(original[o:o+n],"little")}')
        o+=n
    return a

def thunk(x, rva):
    at=x['rva'];resume=at+x['window_size'];suffix=bytes.fromhex(x['suffix_bytes'])
    if x['op']=='bswap':
        dst=x['dest_register'];a=['pushfd']
        if dst!='eax':a += ['push eax',f'mov eax,{dst}']
        a += ['xchg al,ah','rol eax,16','xchg al,ah']
        if dst!='eax':a += [f'mov {dst},eax','pop eax']
        a += ['popfd']
        code=asm(';'.join(a),rva)+suffix
        return code+jump(rva+len(code),resume)
    # PUSHAD's saved ESP is the value AFTER PUSHFD, hence +4 below.
    a=['pushfd','cli','pushad','mov ebp,esp','call anchor','anchor: pop ebx']
    # Deterministic local PIC base, fixed after assembly by decoding the anchor.
    a += ['sub ebx,0x12345678',
          # Debug single-stepping must not run the internal sequence as one op.
          'test dword ptr [ebp+32],0x100','jnz cold']
    if 'memory' in x:
        m=x['memory'];a += [f'mov edi,{m["displacement"]&0xffffffff}']
        for reg,scale in [(m['base'],1),(m['index'],m['scale'])]:
            if not reg:continue
            a += [f'mov eax,[ebp+{SAVED[reg]}]']
            if reg=='esp':a += ['add eax,4']
            if scale!=1:a += [f'shl eax,{ {2:1,4:2,8:3}[scale] }']
            a += ['add edi,eax']
        a += ['cmp edi,0x10000','jb cold','cmp edi,0x7fff0000','jb range_ok',
              'cmp edi,0x80000000','jb cold','range_ok:',
              'mov edx,edi','and edx,0xfff','cmp edx,0xffc','ja cold',
              'mov edx,edi','shr edx,22','mov eax,[edx*4+0xc0300000]',
              'mov edx,eax','and edx,0x9b','cmp edx,3','jne cold',
              'cmp edi,0x80000000','jae pde_ok','test eax,4','jz cold','pde_ok:',
              'mov edx,edi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]',
              'mov edx,eax','and edx,0x61b','cmp edx,3','jne cold',
              'cmp edi,0x80000000','jae pte_ok','test eax,4','jz cold','pte_ok:',
              'and eax,0xfffff000','cmp eax,0x2000000','jae cold',
              'cmp eax,0xa0000','jb ram_ok','cmp eax,0x100000','jb cold','ram_ok:']
    else:
        a += [f'lea edi,[ebp+{SAVED[x["dest_register"]]}]']
    src=SAVED[x['source_register']]
    if x['op']=='xadd':
        if x.get('native_add_dead_result'):
            proof=x['native_add_dead_result']
            assert proof['source_register']==x['source_register'] and proof['guarded_bytes']==x['window_bytes']
            assert proof['kill_rva']>=x['rva']+x['size'] and proof['end_rva']<=x['rva']+x['window_size']
            # The old value is dead before an immediately following, guarded,
            # non-faulting overwrite. Preserve LOCK exactly. Keep the PTE/COW
            # admission above: a real 386 has no CR0.WP supervisor protection.
            lock='lock ' if bytes.fromhex(x['bytes']).startswith(b'\xf0') else ''
            a += [f'mov eax,[ebp+{src}]',f'{lock}add dword ptr [edi],eax','pushfd','pop ecx']
        else:
            a += ['mov eax,[edi]','mov edx,eax',f'add edx,[ebp+{src}]','pushfd','pop ecx',
                  f'mov [ebp+{src}],eax','mov [edi],edx']
    else:
        a += ['mov eax,[ebp+28]','cmp eax,[edi]','pushfd','pop ecx','jne failed',
              f'mov edx,[ebp+{src}]','mov [edi],edx','jmp arithmetic_done',
              'failed: mov eax,[edi]','mov [edi],eax','mov [ebp+28],eax','arithmetic_done:']
    a += [f'and ecx,{FLAGS}',f'and dword ptr [ebp+32],{(~FLAGS)&0xffffffff}',
          'or [ebp+32],ecx','popad','popfd','jmp success','cold:']
    # A miss occurs before operand access. Re-enable the original #UD/#PF route,
    # at the original instruction address, with no residual artificial frame.
    a += restore_instructions(bytes.fromhex(x['window_bytes']),at)
    a += ['popad','popfd',f'jmp {at}','success:']
    code=asm(';'.join(a),rva)
    decoded=list(MD.disasm(code,rva))
    anchor=next(i for i in decoded if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12'
    assert code.count(needle)==1
    code=code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))
    code+=suffix
    return code+jump(rva+len(code),resume)

def initializer(sites, rva, cpu_count_iat=None, cpu_count_rva=None, resume=None):
    # Called only at boot/DriverEntry. No per-operation family/CPUID test.
    # Module code may be pageable. Keep entry IF/IRQL while touching it, before
    # DriverEntry can publish callbacks or begin device work. The loader owns
    # this initialization; this is not a live hotpatch of a running driver.
    a=['pushfd','nop','pushad','cld','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'cmp byte ptr fs:[0x138],3','jne done']
    assert (cpu_count_iat is None)!=(cpu_count_rva is None)
    if cpu_count_iat is not None:
        a += [f'mov eax,[ebx+{cpu_count_iat}]','test eax,eax','jz done','cmp byte ptr [eax],1','jne done']
    else:a += [f'cmp byte ptr [ebx+{cpu_count_rva}],1','jne done']
    for k,x in enumerate(sites):
        original=bytes.fromhex(x['window_bytes']);at=x['rva'];o=0
        while o<len(original):
            n=4 if len(original)-o>=4 else 2 if len(original)-o>=2 else 1
            a += [f'cmp { {1:"byte",2:"word",4:"dword"}[n] } ptr [ebx+{at+o}],{int.from_bytes(original[o:o+n],"little")}',f'jne skip{k}'];o+=n
        a += restore_instructions(jump(at,x['thunk_rva'],len(original)),at)
        a += [f'skip{k}:']
    a += ['done:','popad','popfd']
    a += [f'jmp {resume}' if resume is not None else 'ret']
    code=asm(';'.join(a),rva)
    anchor=next(i for i in MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert code.count(needle)==1
    return code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))

def append_thunks(p, items, start, forbidden=()):
    sites,excluded=select(p,items,forbidden);code=bytearray()
    for x in sites:
        code+=b'\x90'*((-len(code))%16);at=start+len(code)
        binary=thunk(x,at);x.update(thunk_rva=at,thunk_bytes=binary.hex())
        code+=binary
    return bytes(code),sites,excluded

def extend_driver(data, items):
    """Keep every original RVA and relocation; grow the final section resident.

    Adds an independent ntoskrnl import descriptor for KeNumberProcessors, while
    preserving the original descriptors/IAT. Appended code uses only relative
    addressing; the loader supplies the new IAT pointer. No new HIGHLOW fixups.
    """
    p=pefile.PE(data=data);last=p.sections[-1]
    assert p.FILE_HEADER.Machine==0x14c and p.OPTIONAL_HEADER.Subsystem==1
    assert p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size==0, 'Signed overlay requires explicit treatment'
    raw_end=last.PointerToRawData+last.SizeOfRawData
    overlay=data[raw_end:]
    if overlay and not (len(overlay)==272 and overlay[:8]==struct.pack('<II',1,272)):
        return None,dict(selected=[],excluded=[dict(rva=x['rva'],op=x['op'],reason='Nonstandard debug overlay retained for separate review') for x in items])
    assert p.FILE_HEADER.PointerToSymbolTable==0, 'COFF symbol pointers require separate handling'
    start=last.VirtualAddress+align(max(last.Misc_VirtualSize,last.SizeOfRawData),16)
    code,sites,excluded=append_thunks(p,items,start)
    if not sites:return None,dict(selected=[],excluded=excluded)
    blob=bytearray(code);blob+=b'\0'*((-len(blob))%16)
    # Name tables for a second descriptor do not overwrite existing IAT slots.
    dll=start+len(blob);blob+=b'ntoskrnl.exe\0'
    name=start+len(blob);blob+=b'\0\0KeNumberProcessors\0';blob+=b'\0'*((-len(blob))%4)
    lookup=start+len(blob);blob+=struct.pack('<II',name,0)
    iat=start+len(blob);blob+=struct.pack('<II',name,0)
    imports=start+len(blob)
    directory=p.OPTIONAL_HEADER.DATA_DIRECTORY[1]
    for d in p.DIRECTORY_ENTRY_IMPORT:blob+=d.struct.__pack__()
    blob+=struct.pack('<5I',lookup,0,0,dll,iat)+bytes(20)
    blob+=b'\0'*((-len(blob))%16);entry=start+len(blob)
    wrapper=initializer(sites,entry,cpu_count_iat=iat,resume=p.OPTIONAL_HEADER.AddressOfEntryPoint)
    blob+=wrapper
    off=last.PointerToRawData+(start-last.VirtualAddress)
    raw_size=align(off+len(blob)-last.PointerToRawData,p.OPTIONAL_HEADER.FileAlignment)
    new_raw_end=last.PointerToRawData+raw_size
    result=bytearray(data[:raw_end]+bytes(new_raw_end-raw_end)+overlay)
    result[off:off+len(blob)]=blob
    def setf(s,f,v):struct.pack_into('<I',result,s.get_field_absolute_offset(f),v)
    for debug in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        pointer=debug.struct.PointerToRawData
        if pointer>=raw_end and debug.struct.SizeOfData:
            assert pointer+debug.struct.SizeOfData<=len(data)
            setf(debug.struct,'PointerToRawData',pointer+new_raw_end-raw_end)
    setf(last,'Misc_VirtualSize',start-last.VirtualAddress+len(blob));setf(last,'SizeOfRawData',raw_size)
    setf(last,'Characteristics',(last.Characteristics|0xe0000060)&~0x02000000)
    result[last.get_file_offset():last.get_file_offset()+8]=b'.386dir\0'
    setf(p.OPTIONAL_HEADER,'SizeOfImage',align(last.VirtualAddress+max(start-last.VirtualAddress+len(blob),raw_size),p.OPTIONAL_HEADER.SectionAlignment))
    setf(p.OPTIONAL_HEADER,'AddressOfEntryPoint',entry)
    setf(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+raw_size-last.SizeOfRawData)
    setf(directory,'VirtualAddress',imports);setf(directory,'Size',(len(p.DIRECTORY_ENTRY_IMPORT)+2)*20)
    setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'VirtualAddress',0);setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[11],'Size',0)
    q=pefile.PE(data=bytes(result));setf(q.OPTIONAL_HEADER,'CheckSum',q.generate_checksum())
    q=pefile.PE(data=bytes(result));assert q.verify_checksum()
    assert len(q.DIRECTORY_ENTRY_IMPORT)==len(p.DIRECTORY_ENTRY_IMPORT)+1
    assert q.DIRECTORY_ENTRY_IMPORT[-1].imports[0].name==b'KeNumberProcessors'
    assert q.OPTIONAL_HEADER.DATA_DIRECTORY[5].__pack__()==p.OPTIONAL_HEADER.DATA_DIRECTORY[5].__pack__()
    for x in sites:assert q.get_data(x['rva'],x['window_size'])==bytes.fromhex(x['window_bytes'])
    return bytes(result),dict(selected=sites,excluded=excluded,helper_rva=start,helper_size=len(blob),entry_rva=entry,
                             original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,cpu_count_iat=iat,
                             original_sha256=sha(data),sha256=sha(result),checksum=q.OPTIONAL_HEADER.CheckSum,
                             image_size=q.OPTIONAL_HEADER.SizeOfImage,original_size=p.OPTIONAL_HEADER.SizeOfImage,
                             original_checksum=p.OPTIONAL_HEADER.CheckSum,relocations_preserved=True,
                             original_IAT_preserved=True,code_sites_unchanged_on_disk=True)

def prepare_drivers(iteration=27):
    out=R/f'installer-v{iteration}';out.mkdir(exist_ok=True);dest=out/'drivers';dest.mkdir(exist_ok=False)
    m=json.loads((R/'installer-v19/ntoskrnl.exe.manifest.json').read_text());groups=collections.defaultdict(list)
    for x in m['items']:
        if x.get('domain')=='driver':
            group=groups[x['module']['sha256']]
            if not any(y['rva']==x['rva'] for y in group):group.append(x)
    rows=[]
    for digest,items in groups.items():
        path=items[0]['source_path']
        source=R/'expanded'/path;data=source.read_bytes();assert sha(data)==items[0]['module']['sha256']
        binary,report=extend_driver(data,items)
        report.update(module=items[0]['module_name'],source_path=path)
        if binary is not None:
            target=dest/(sha(data)[:16]+'-'+report['module']);target.write_bytes(binary);report['path']=str(target)
        rows.append(report)
        print(report['module'],len(report['selected']),len(report['excluded']),flush=True)
    report=dict(iteration=iteration,modules=rows,scope='Experimental conservative direct detours; original user #UD policy preserved',
                cold_policy='Restore original site and permanently fall back to existing #UD/#PF until next load',
                static_limit='Indirect branch destinations without relocations are not proven; live boot tests still required')
    (out/'direct-drivers.json').write_text(json.dumps(report,indent=2)+'\n')
    return report

def append_kernel_backend(p, name, rva, code, items, cfg):
    result=bytearray(code);result+=b'\x90'*((-len(result))%16)
    start=rva+len(result)
    forbidden=[(cfg['hook'],cfg['hook']+6),(cfg['gate']-4,cfg['gate']+17)]
    binary,sites,excluded=append_thunks(p,[x for x in items if x.get('domain','kernel')=='kernel'],start,forbidden)
    result+=binary;result+=b'\x90'*((-len(result))%16)
    special,functions=kernel_byte_swap_functions(p,rva+len(result))
    result+=special;sites+=functions
    covered={a for f in functions for a in f['optimized_instruction_rvas']}
    excluded=[x for x in excluded if x['rva'] not in covered]
    result+=b'\x90'*((-len(result))%16)
    entry=rva+len(result)
    ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    init=initializer(sites,entry,cpu_count_rva=ex['KeNumberProcessors'])
    # Preserve the original boot CMP's flags before joining the accepted path.
    result+=init[:-1]+asm('cmp byte ptr [esi+0x18],3',entry+len(init)-1)
    result+=jump(rva+len(result),cfg['gate']+17)
    return bytes(result),dict(selected=sites,excluded=excluded,initializer_rva=entry,
                             gate_rva=cfg['gate']-4,gate_original=p.get_data(cfg['gate']-4,6).hex(),
                             gate_bytes=jump(cfg['gate']-4,entry,6).hex(),
                             helper_rva=start,helper_size=len(result)-(start-rva),
                             native_cx8_initialization_preserved=True)

def kernel_byte_swap_functions(p, start):
    """Whole, exact exported routines avoid detouring a two-byte BSWAP.

    Register-only body, no relocations or interior exported/branch targets;
    the native return and calling convention are preserved. No operand probe.
    """
    ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    specs=[('RtlUlongByteSwap','8bc10fc8c3',
            'mov eax,ecx; pushfd; xchg al,ah; rol eax,16; xchg al,ah; popfd; ret',[2]),
           ('RtlUlonglongByteSwap','8bd08bc10fca0fc8c3',
            'mov edx,eax; mov eax,ecx; pushfd; xchg dl,dh; rol edx,16; xchg dl,dh; xchg al,ah; rol eax,16; xchg al,ah; popfd; ret',[4,6])]
    result=bytearray();rows=[];targets,_=code_boundaries(p)
    for name,original,code,offsets in specs:
        at=ex[name];original=bytes.fromhex(original);assert p.get_data(at,len(original))==original
        assert not any(at<t<at+len(original) for t in targets), 'Interior entry needs its own preserved route'
        assert not any(at<=e.rva<at+len(original) for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
        result+=b'\x90'*((-len(result))%16);rva=start+len(result);binary=asm(code,rva);result+=binary
        rows.append(dict(rva=at,size=len(original),bytes=original.hex(),window_bytes=original.hex(),window_size=len(original),
                         op='bswap',function_template=name,thunk_rva=rva,thunk_bytes=binary.hex(),
                         optimized_instruction_rvas=[at+o for o in offsets],calling_convention='Exact original register ABI / near RET'))
    return bytes(result),rows

if __name__=='__main__':prepare_drivers()
