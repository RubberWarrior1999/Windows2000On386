"""Generate a real two-byte function compaction; never call the tail free."""
import hashlib,json,struct
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import R
from portable_arithmetic_proofs_v56 import dependency
from combined_synthesis_v57x import decoded,g

START,AT,AFTER,END,TABLE=0x4d866,0x4d922,0x4d92d,0x4da5e,0x4da5e
def main():
    out=OUT/'compact-div';out.mkdir(parents=True,exist_ok=True)
    source=R/'installer-v44/user/eedd747a70c0a509-kernel32.dll';raw=source.read_bytes();sha=hashlib.sha256(raw).hexdigest()
    assert sha=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    pe=dependency('pefile');cs=dependency('capstone');z=dependency('z3');p=pe.PE(data=raw);md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    ins=list(md.disasm(p.get_data(START,END-START),START));assert sum(i.size for i in ins)==END-START and ins[-1].mnemonic=='ret'
    mapping={i.address:i.address-(2 if i.address>=AFTER else 0) for i in ins if not AT<i.address<AFTER}
    new=bytes.fromhex('29da8d1c1a4883f808');old=p.get_data(AT,11);assert old.hex()=='8bd06bd2f603da4883f808'
    initial={r:z.BitVec('entry_'+r,32) for r in g.GPRS};a=decoded(old,initial,z,cs);b=decoded(new,initial,z,cs)
    pre=initial['ebx']==10*initial['eax']+initial['edx'];s=z.Solver();s.add(pre);assert s.check()==z.sat
    s.add(z.Or(*[a['regs'][r]!=b['regs'][r] for r in g.GPRS],*[a['flags'][f]!=b['flags'][f] for f in a['flags']]));assert s.check()==z.unsat
    (out/'DIV10-window.smt2').write_text(s.to_smt2())
    modified=bytearray(raw);rows=[];moved_relocs={};control=[]
    relocs={e.rva:e for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3}
    targets=list(struct.unpack('<9I',p.get_data(TABLE,36)));base=p.OPTIONAL_HEADER.ImageBase
    assert targets==[base+x for x in [0x4d936,0x4d93a,0x4d941,0x4d948,0x4d94f,0x4d956,0x4d95d,0x4d964,0x4d96b]]
    for i in ins:
        if AT<i.address<AFTER:continue
        dest=mapping[i.address];blob=bytearray(new if i.address==AT else i.bytes)
        if i.address!=AT and i.mnemonic.startswith(('j','call','loop')) and len(i.operands)==1 and i.operands[0].type==cs.x86_const.X86_OP_IMM:
            target=i.operands[0].imm;assert not START<=target<END or target in mapping
            target=mapping.get(target,target);delta=target-(dest+len(blob));assert i.imm_size in [1,4]
            blob[i.imm_offset:i.imm_offset+i.imm_size]=delta.to_bytes(i.imm_size,'little',signed=True)
            control.append(dict(old=i.address,new=dest,target=target))
        for r in relocs:
            if i.address<=r<i.address+i.size:
                nr=dest+r-i.address;assert i.address!=AT and r-i.address+4<=len(blob)
                if nr!=r:moved_relocs[r]=nr
        off=p.get_offset_from_rva(dest);modified[off:off+len(blob)]=blob
        rows.append(dict(old_RVA=i.address,new_RVA=dest,old=i.bytes.hex(),new=blob.hex()))
    assert moved_relocs=={0x4d932:0x4d930},moved_relocs
    for oldr,newr in moved_relocs.items():
        e=relocs[oldr];assert oldr>>12==newr>>12
        struct.pack_into('<H',modified,e.struct.get_file_offset(),0x3000|(newr&4095))
    for n,target in enumerate(targets):
        assert TABLE+4*n in relocs
        struct.pack_into('<I',modified,p.get_offset_from_rva(TABLE+4*n),base+mapping[target-base])
    # Count bytes from the encoding: this DIV100 window is TEN bytes.
    assert p.get_data(0x4d8a6,10).hex()=='8bc86bc99c03d983f803'
    off=p.get_offset_from_rva(0x4d8a6);modified[off:off+10]=bytes.fromhex('89d129d98d5a0083f803')
    q=pe.PE(data=bytes(modified));struct.pack_into('<I',modified,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum());q=pe.PE(data=bytes(modified));assert q.verify_checksum()
    newrelocs={e.rva for block in q.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3};assert newrelocs==(set(relocs)-set(moved_relocs))|set(moved_relocs.values())
    checks=[]
    for loadbase in [base,0x51000000,0x60000000]:
        relocated=pe.PE(data=bytes(modified));relocated.relocate_image(loadbase)
        assert struct.unpack('<9I',relocated.get_data(TABLE,36))==tuple(loadbase+mapping[t-base] for t in targets)
        assert int.from_bytes(relocated.get_data(0x4d930,4),'little')==loadbase+TABLE
        checks.append(dict(base=hex(loadbase),jump_table=True,indirect_operand=True))
    dest=out/'kernel32-lab.dll';dest.write_bytes(modified)
    report=dict(status='LAB_RELAYOUT_BUILT_NOT_ADMITTED',source=str(source),source_sha256=sha,path=str(dest),sha256=hashlib.sha256(modified).hexdigest(),function=[START,END],mapping=rows,direct_transfers=control,
      indirect_jump=dict(old=0x4d92f,new=0x4d92d,table_RVA=TABLE,entries=9,old_targets=targets,new_targets=[base+mapping[t-base] for t in targets]),
      moved_relocations=[dict(old=a,new=b) for a,b in moved_relocs.items()],relocation_checks=checks,
      tail=dict(start=END-2,end=END,bytes=2,old_bytes_retained=True,certified_free=False,assigned_bytes=0),
      window_proof='UNSAT_ALL_GPR_AND_SIX_FLAGS_UNDER_FEASIBLE_DIV_RELATION',
      original_DIV_and_DE_preserved=True,full_entry_and_observer_closure=False,full_exception_contract=False,
      blockers=['All indirect entries and code-as-data consumers must be closed',
       'Relocated CALL return addresses and exception PCs require contextual observer/handler audit',
       'Whole-function Windows A/B and reproducible timings pending; two bytes are not assignable'],production_promoted=False,ISO_changes=0)
    (out/'manifest.json').write_text(json.dumps(report,indent=2));print('REAL COMPACTION BUILT; 9 table entries and 1 relocation repaired; 2 bytes POTENTIAL, 0 certified')

if __name__=='__main__':main()
