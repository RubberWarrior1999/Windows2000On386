"""Independent code/data and executable-contract validation of v42 proposals.

Relocated executable pointers are incoming-state barriers, not automatic proof
that a pointer addresses code. Only entry/export/direct-call reach qualifies.
"""
import json,gzip,collections,struct,functools,random,time
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'reports/strength-v42/exhaustive';RUN=O/'scan-v2'
REGS=dict(eax=UC_X86_REG_EAX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,ebx=UC_X86_REG_EBX,esp=UC_X86_REG_ESP,ebp=UC_X86_REG_EBP,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI)

@functools.lru_cache(maxsize=1)
def parent_entries():
    answer=collections.defaultdict(set)
    for name in ('installer-v34/direct-drivers.json','installer-v34/interlocked.json','installer-v35/user-atomics.json','installer-v41/graphics.json'):
        r=json.loads((R/name).read_text())
        for row in r.get('modules',[]):
            for key in ('original_entry_rva','resume_entry_rva'):
                if row.get(key):answer[row['sha256']].add(row[key])
    return answer

def authoritative_code(p,sha):
    cut=min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')),default=p.OPTIONAL_HEADER.SizeOfImage)
    data=[]
    for index in (0,1,2,3,5,6,9,10,11,12,13):
        dd=p.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        if dd.VirtualAddress and dd.Size:data.append((dd.VirtualAddress,dd.VirtualAddress+dd.Size))
    for desc in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
        n=len(desc.imports)+1
        data.extend([(desc.struct.FirstThunk,desc.struct.FirstThunk+4*n),(desc.struct.OriginalFirstThunk,desc.struct.OriginalFirstThunk+4*n),
                     (desc.struct.Name,desc.struct.Name+len(desc.dll)+1)])
        for item in desc.imports:
            name_rva=item.hint_name_table_rva
            if item.name and name_rva is not None:data.append((name_rva,name_rva+len(item.name)+3))
    for symbol in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
        if symbol.name and symbol.name_offset:
            at=p.get_rva_from_offset(symbol.name_offset);data.append((at,at+len(symbol.name)+1))
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32)
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|parent_entries().get(sha,set())
    roots.update(x.address for x in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder)
    todo=list(roots);fw={};owners={};ambiguous=set();unknown=[];edges={}
    while todo:
        at=todo.pop()
        if at in fw or not 0<=at<cut:continue
        sec=p.get_section_by_rva(at)
        if sec is None or not sec.Characteristics&0x20000000 or not sec.Characteristics&0x20:continue
        if any(lo<=at<hi for lo,hi in data):continue
        z=next(md.disasm_lite(p.get_data(at,15),at),None)
        if z is None:continue
        _,n,op,args=z
        if any(at<hi and at+n>lo for lo,hi in data):continue
        fw[at]=(n,op,args)
        for q in range(at,at+n):
            if q in owners and owners[q]!=at:ambiguous.update((at,owners[q]))
            owners[q]=at
        target=None
        if args.startswith('0x'):
            try:target=int(args,16)
            except ValueError:pass
        nxt=[]
        if op in ('ret','retf','iret','iretd','int3','ud2','hlt'):pass
        elif op=='jmp':
            if target is not None:nxt=[target]
            else:unknown.append(at)
        elif op.startswith(('j','loop')):nxt=[at+n]+([target] if target is not None else [])
        elif op=='call':nxt=[at+n]+([target] if target is not None else [])
        elif op in ('int','into','sysenter','sysexit'):pass
        else:nxt=[at+n]
        edges[at]=nxt;todo.extend(nxt)
    return fw,ambiguous,data,unknown,edges

def execute(row,c,seed,modified,invalid_memory=False):
    p=d.pefile.PE(row['path']);base=p.OPTIONAL_HEADER.ImageBase;at=c['rva'];raw=bytes.fromhex(c['bytes']);new=bytes.fromhex(c['selected']['bytes'])
    page=at&~4095;u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base+page,4096);u.mem_write(base+page,p.get_data(page,4096).ljust(4096,b'\0'))
    if modified:u.mem_write(base+at,new)
    rng=random.Random(seed);values={name:rng.getrandbits(32) for name in REGS};edge=(0,1,2,0xffffffff,0x7fffffff,0x80000000,0x7fff,0x8000,0xffff,0x12345678)
    value=edge[seed%len(edge)] if seed<len(edge)*2 else rng.getrandbits(32);width=c['operand_bits'];mask=(1<<width)-1
    def low(name,value):
        full,shift=b.FAMILIES[name];values[full]=(values[full]&~(mask<<shift))|((value&mask)<<shift)
    ins=next(d.MD.disasm(raw,at));oper=ins.operands
    provenance=c['constant_provenance']
    if provenance=='constant propagated to multiplier register':low(ins.reg_name(oper[1].reg),c['multiplier']);low(c['destination'],value)
    elif provenance.startswith('constant destination'):
        low(c['destination'],c['multiplier'])
        if c['variable_source']:low(c['variable_source'],value)
    elif c['variable_source']:low(c['variable_source'],value)
    if c['memory_source']:
        m=oper[1].mem;ea=((values[ins.reg_name(m.base)] if m.base else 0)+(values[ins.reg_name(m.index)] if m.index else 0)*m.scale+m.disp)&0xffffffff
        if not invalid_memory:
            for target in set((ea&~4095,(ea+width//8-1)&~4095)):
                if target!=base+page:u.mem_map(target,4096)
            u.mem_write(ea,(value&mask).to_bytes(width//8,'little'))
        elif ea&~4095==base+page:return None
    for name,reg in REGS.items():u.reg_write(reg,values[name])
    flags=(0x202,0xed7,2,0x447)[seed%4];u.reg_write(UC_X86_REG_EFLAGS,flags)
    proof={x['rva'] for x in c['selected']['flag_proof']['instructions']};fault=[];steps=[0];restored=[False]
    def hook(cpu,pc,n,_):
        rva=pc-base;steps[0]+=1
        if not modified and rva==at+len(raw) and not restored[0]:
            # The actual 86Box interpreter retains IMUL's four undefined flags.
            f=cpu.reg_read(UC_X86_REG_EFLAGS);cpu.reg_write(UC_X86_REG_EFLAGS,(f&~0xd4)|(flags&0xd4));restored[0]=True
        if rva>=at+len(raw) and rva not in proof:cpu.emu_stop()
    def bad(cpu,kind,address,n,value,_):fault.append(dict(kind=kind,address=address,size=n));return False
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    try:u.emu_start(base+at,0,count=100)
    except UcError:
        if not fault:raise
    assert steps[0]<100,(row['module'],hex(at),'proof did not terminate')
    result=dict(registers={name:u.reg_read(reg) for name,reg in REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),eip=u.reg_read(UC_X86_REG_EIP),fault=fault)
    return result

def main():
    source=json.loads((O/'audit-complete.json').read_text());assert source['status'].startswith('STATIC_');approved=[];rejected=[];tests=0
    for row in source['modules']:
        if not row['approved']:continue
        with gzip.open(row['report'],'rt',encoding='utf-8') as f:r=json.load(f)
        p=d.pefile.PE(row['path']);fw,bad,data,unknown,edges=authoritative_code(p,row['sha256'])
        for c in r['candidates']:
            if not c['approved']:continue
            why=[]
            if c['rva'] not in fw:why.append('Relocated byte pointer or unproved indirect entry is not function/code authority')
            if any(c['rva']<hi and c['rva']+len(bytes.fromhex(c['bytes']))>lo for lo,hi in data):why.append('Known import/export/resource/PE data overlaps the proposed instruction')
            if c['rva'] in bad:why.append('Ambiguous ordinary-code decoding')
            if c.get('constant_guards'):
                guards=sorted(c['constant_guards'],key=lambda x:x['rva'])
                if any(g['rva'] not in fw or fw[g['rva']][1].startswith(('j','call','loop')) for g in guards):why.append('Register constant requires incomplete/shared incoming-edge proof')
                if any(g['rva']+len(bytes.fromhex(g['bytes']))!=h['rva'] for g,h in zip(guards,guards[1:])) or guards[-1]['rva']+len(bytes.fromhex(guards[-1]['bytes']))!=c['rva']:why.append('Register constant is not a contiguous closed ordinary block')
            item=dict(module=row['module'],source=row['path'],sha256=row['sha256'],rva=c['rva'],candidate=c,reasons=why)
            if why:rejected.append(item);continue
            for seed in range(32):
                old=execute(row,c,seed,False);new=execute(row,c,seed,True)
                assert old==new,(row['module'],hex(c['rva']),c['selected']['asm'],seed,old,new);tests+=1
                if c['memory_source']:
                    old=execute(row,c,seed,False,True);new=execute(row,c,seed,True,True)
                    if old is not None and new is not None:assert old==new,(row['module'],hex(c['rva']),'memory-fault context',old,new);tests+=1
            approved.append(item)
        print('Validated',row['module'],'cumulative sites',len(approved),'rejected',len(rejected),flush=True)
    report=dict(status='LAB_VALIDATED_PLANS_NOT_INSTALLED',source_audit=str(O/'audit-complete.json'),approved=approved,rejected_after_independent_code_validation=rejected,
        approved_sites=len(approved),single_instruction_sites=sum(x['candidate']['selected']['operations']+(1 if x['candidate']['memory_source'] else 0)==1 for x in approved),
        differential_cases=tests,extra_execution_windows=False,bytes_changed_in_production=0,original_486_and_higher_binaries_preserved=True,
        conditional_on_one_time_386_selection=True,CPU_selection_not_yet_integrated=True,unknown_indirect_entries_not_assumed_safe=True,
        functional_flags_model='Defined IMUL CF/OF, with other flags retained as observed in the exact 86Box interpreter; newly modified undefined flags must be killed before observation/fault')
    target=O/'validated-plans.json';assert not target.exists();target.write_text(json.dumps(report,indent=2)+'\n');print('FINAL',len(approved),'sites /',tests,'cases',flush=True)

if __name__=='__main__':main()
