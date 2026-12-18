"""Locate stock IBM VGA device/init in the exact release binary, offline."""
import struct
from v66_common import *
import direct_386_backend as D
from prepare_movzx_windows_v47 import NT4

def hits(raw,needle):
    at=raw.find(needle)
    while at>=0:yield at;at=raw.find(needle,at+1)

def main():
    exe=NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9';raw=exe.read_bytes();pe=D.pefile.PE(data=raw,fast_load=True);base=pe.OPTIONAL_HEADER.ImageBase;cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True;rows=[]
    for textoff in hits(raw,b'IBM VGA\0'):
        textRVA=pe.get_rva_from_offset(textoff)
        for at in hits(raw,struct.pack('<Q',base+textRVA)):
            dev=pe.get_rva_from_offset(at);data=raw[at:at+112];pointers=[]
            for off in range(16,96,8):
                address=struct.unpack_from('<Q',data,off)[0]-base;sec=pe.get_section_by_rva(address)
                if sec is not None and sec.Characteristics&0x20000000:pointers.append(dict(offset=off,RVA=address))
            if not pointers:continue
            init=pointers[0]['RVA'];code=list(md.disasm(pe.get_data(init,640),init));listing=[]
            for ins in code:
                listing.append(dict(RVA=ins.address,hex=ins.bytes.hex(),assembly=ins.mnemonic+' '+ins.op_str))
                if ins.group(cs.CS_GRP_RET):break
            calls=[dict(at=i.address,target=i.operands[0].imm) for i in code if i.group(cs.CS_GRP_CALL) and i.operands[0].type==cs.x86.X86_OP_IMM]
            rows.append(dict(device_RVA=dev,name_RVA=textRVA,metadata_hex=data.hex(),function_pointers=pointers,init_RVA=init,init_listing=listing,calls=calls))
    save('boot/VGA-release-device.json',dict(exe_sha256=sha(exe),preferred_base=base,devices=rows,live_pointer_bound=False))
    for row in rows:
        print('DEVICE',hex(row['device_RVA']),'INIT',hex(row['init_RVA']),flush=True)
        print('\n'.join(f"{i['RVA']:x} {i['assembly']}" for i in row['init_listing']),flush=True)

if __name__=='__main__':main()
