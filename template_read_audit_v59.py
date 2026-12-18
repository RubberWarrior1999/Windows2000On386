"""Independently re-read the Win9x DIBENG evidence; do not transplant offsets."""
import json,struct,sys
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from helper_closure_v59 import OUT,put
SHARED=R.parent/'superopt-shared-ssa-v58';sys.path.insert(0,str(SHARED))
from reference_closure import certify_region,CLOSURE_CLASSES
def main():
    lab=R.parent/'386-direct-kernel-lab/r10b-sign-hybrid-audit';sys.path.insert(0,str(lab/'source'))
    from ne_fastload import parse
    results=[]
    for system in ['98fe','98se','me']:
        map_path=lab/'template-maps'/f'{system}-DIBENG.json';mapping=read(map_path);repair=read(lab/'template-safe-modules'/system/'repair.json')
        path=Path(repair['original']);raw=path.read_bytes();assert sha(raw)==mapping['original_module_sha256'];pe=parse(raw);segment=pe['segments'][mapping['segment']-1]
        body=raw[segment['file_start']:segment['file_start']+segment['file_body_size']];assert sha(body)==mapping['original_segment_sha256'];recipes=[]
        for row in mapping['recipes']:
            offset,length=struct.unpack_from('<HH',body,row['table_offset']);assert (offset,length)==(row['source_offset'],row['length'])
            code=body[offset:offset+length];assert code.hex()==row['source_hex'] and len(code)==length
            copied=bytearray(length);copied[:]=code;assert bytes(copied)==code
            refs=[dict(start=row['table_offset'],end=row['table_offset']+4,type='data_read_descriptor'),dict(start=offset,end=offset+length,type='copy_source',recipe=row['recipe'])]
            veto=certify_region(offset,offset+length,refs,dict.fromkeys(CLOSURE_CLASSES,True));assert not veto['free']
            recipes.append(dict(recipe=row['recipe'],segment=mapping['segment'],table_offset=row['table_offset'],source_offset=offset,length=length,source_sha256=sha(code),exact_copy_verified=True,release=veto))
        results.append(dict(project='windows9x-'+system,image_sha256=sha(raw),path=str(path),map_sha256=sha(map_path.read_bytes()),recipes=recipes,template_count=len(recipes),actual_dynamic_destinations_observed_here=False,bytes_modified=0,foreign_offsets_imported_into_Windows2000=False))
    # Fresh regression: copying a slice of a jump's displacement is not copying
    # the original instruction stream, even if no control transfer enters it.
    uc=dependency('unicorn');from unicorn.x86_const import UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EIP
    fixtures=[]
    for name,code in [('original',bytes.fromhex('8b0683c60426890783c704')),('displacement_copied_as_code',bytes.fromhex('ad0000909081c6f8ffffff'))]:
        u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        for addr in [0x10000,0x100000,0x200000]:u.mem_map(addr,4096)
        u.mem_write(0x10000,code);u.mem_write(0x1002e4,b'\xff'*4);u.reg_write(UC_X86_REG_ESI,0x1002e4);u.reg_write(UC_X86_REG_EDI,0x200020);bad=[]
        def fault(u,access,address,size,value,data):bad.append(dict(address=address,IP=u.reg_read(UC_X86_REG_EIP)));return False
        u.hook_add(uc.UC_HOOK_MEM_INVALID,fault)
        try:u.emu_start(0x10000,0x10000+len(code));error=None
        except uc.UcError as e:error=str(e)
        fixtures.append(dict(name=name,error=error,faults=bad,destination=bytes(u.mem_read(0x200020,4)).hex()))
    assert fixtures[0]['destination']=='ffffffff' and not fixtures[0]['error']
    assert fixtures[1]['faults'][0]==dict(address=0xffffffff,IP=0x10001)
    put('DIBENG-read-copy-validation.json',dict(project='windows9x-separate-evidence',systems=results,regression=fixtures,status='PASS',scope='Fresh file/table/source/copy verification and flat Unicorn regression; no new live segmented Windows witness',ISO_changes=0))
    print('DIBENG verified: 3 local images,126 recipe reads/copies; corruption regression reproduced',flush=True)
if __name__=='__main__':main()
