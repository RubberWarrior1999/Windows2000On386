"""Preserve CPU-probe observations and audit known entries into the15-byte fold."""
import collections,json,struct
from pathlib import Path
import constant_fold_v56 as f
from inspect_constant_sites_v56 import rooted_index,direct
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

def execute(raw,inject):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x2000);u.mem_map(0x80000,0x2000);u.mem_write(0x10000,raw)
    u.mem_write(0x81000,struct.pack('<I',0x11000));u.reg_write(UC_X86_REG_ESP,0x81000);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    decoded={i.address:i for i in f.d.MD.disasm(raw,0x10000)};mul_next={i.address+i.size for i in decoded.values() if i.mnemonic=='mul'};injected=[]
    def code(uc,at,size,data):
        if inject and at in mul_next:
            uc.reg_write(UC_X86_REG_EDX,uc.reg_read(UC_X86_REG_EDX)^1);injected.append(at)
    u.hook_add(UC_HOOK_CODE,code);u.emu_start(0x10000,0x11000,count=100)
    return dict(EAX=hex(u.reg_read(UC_X86_REG_EAX)),EDX=hex(u.reg_read(UC_X86_REG_EDX)),ECX=hex(u.reg_read(UC_X86_REG_ECX)),
        CF=u.reg_read(UC_X86_REG_EFLAGS)&1,injected_MUL_observations=injected)

def main():
    targets=json.loads((f.O/'target-proofs.json').read_text());results=[]
    for site in targets['kernel_fold']:
        p=f.d.pefile.PE(site['source']);raw=Path(site['source']).read_bytes();start=site['rva'];interior=start+5
        graph,bad,data,unknown,root_targets,relocs=rooted_index(p,site['source_sha256'])
        boundaries=[start,start+5,start+10,start+12];refs={pc:[] for pc in boundaries};linear_hits=[];absolute=[]
        for pc,(size,op,args) in graph.items():
            target=direct(op,args)
            if target in refs:refs[target].append(dict(source=pc,assembly=op+' '+args,kind='ROOTED_DIRECT'))
            if pc+size in refs and op not in ['jmp','ret','retf','iretd','iret','ud2','hlt','int3']:
                refs[pc+size].append(dict(source=pc,assembly=op+' '+args,kind='ROOTED_FALLTHROUGH'))
        md=f.d.Cs(f.d.CS_ARCH_X86,f.d.CS_MODE_32);md.skipdata=True
        for section in p.sections:
            if not section.Characteristics&0x20000000:continue
            for pc,size,op,args in md.disasm_lite(section.get_data(),section.VirtualAddress):
                target=direct(op,args)
                if target in boundaries:linear_hits.append(dict(source=pc,target=target,assembly=op+' '+args,rooted=pc in graph))
        for target in boundaries:
            for value,kind in [(target,'RVA'),(target+p.OPTIONAL_HEADER.ImageBase,'VA')]:
                token=struct.pack('<I',value);offset=raw.find(token)
                while offset>=0:absolute.append(dict(target=target,kind=kind,file_offset=offset,relocation_field=p.get_rva_from_offset(offset) in relocs));offset=raw.find(token,offset+1)
        external_inner=[ref for ref in refs[interior] if ref['source']!=start]
        known_condition=not external_inner and interior not in root_targets and not any(hit['target']==interior for hit in absolute)
        old=p.get_data(start,0x1c);new=bytes.fromhex(site['alternative'])+old[15:]
        assert old[-1]==0xc3
        normal_old,normal_new=execute(old,False),execute(new,False)
        assert normal_old==normal_new and normal_old['CF']==0
        faulty_old,faulty_new=execute(old,True),execute(new,True)
        assert faulty_old['CF']==1 and faulty_new['CF']==0 and faulty_old['injected_MUL_observations'] and not faulty_new['injected_MUL_observations']
        results.append(dict(module=site['module'],source_sha256=site['source_sha256'],rva=start,interior_rva=interior,
            all_original_boundary_incoming={hex(pc):ref for pc,ref in refs.items()},linear_direct_references=linear_hits,raw_absolute_references=absolute,
            ECX_81_dominates_in_known_CFG=known_condition,all_indirect_generated_entries_closed=False,
            original_boundaries=[hex(pc) for pc in boundaries],new_boundaries=[hex(start+i.address) for i in f.s.m.instructions(bytes.fromhex(site['alternative']))],
            old_CMP_boundary_no_longer_valid_new_instruction=True,normal_original=normal_old,normal_folded=normal_new,
            simulated_bad_multiplier_original=faulty_old,simulated_bad_multiplier_folded=faulty_new,
            diagnostic_failure_observation_lost=True,production_approved=False,
            conclusion='Arithmetic equivalence is proved for the legitimate known entry, but the replacement removes the intended MUL reliability observation. Preserve the diagnostic.'))
    f.s.v.dump(f.O/'entry-and-diagnostic-tests.json',dict(status='PASS',sites=results,
        injected_fault_model='Simulated wrong result of the probed physical MUL; not an ordinary ISA counterexample or a memory fault.',
        primary_analysis_source='https://geoffchappell.com/studies/windows/km/cpu/precpuid.htm',
        vendor_errata_source='https://docs.pcjs.org/manuals/intel/80386/80386_B1-1987-09-01.pdf',ISO_changes=0))
    print('ENTRY AND HARDWARE DIAGNOSTIC REGRESSIONS PASS',len(results),flush=True)

if __name__=='__main__':main()
