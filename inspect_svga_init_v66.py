"""Inspect only the IBM-VGA-derived init target in the stock binary."""
from v66_common import *
from prepare_movzx_windows_v47 import NT4
import direct_386_backend as D

def main():
    meta=read(O/'boot/VGA-release-device.json');row=meta['devices'][0];assert row['init_RVA']==0x50b650 and any(c['at']==0x50b700 and c['target']==0x513530 for c in row['calls']);p=D.pefile.PE(str(NT4/'emulator52/86Box.exe'),fast_load=True);cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    rows=[]
    for i in md.disasm(p.get_data(0x513530,0x1800),0x513530):
        rows.append(dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str))
        if i.group(cs.CS_GRP_RET):break
    save('boot/SVGA-init-listing.json',dict(derived_call_RVA=0x50b700,SVGA_init_RVA=0x513530,instructions=rows,exe_sha256=meta['exe_sha256']))
    print('\n'.join(f"{r['RVA']:x} {r['bytes']:22} {r['assembly']}" for r in rows),flush=True)

if __name__=='__main__':main()
