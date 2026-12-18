"""Bind release 5.2 CPU fields independently of other rebuilt profilers."""
import struct
from v66_common import *
import direct_386_backend as D
from prepare_movzx_windows_v47 import NT4

def hits(data,needle):
    at=data.find(needle)
    while at>=0:yield at;at=data.find(needle,at+1)

def main():
    exe=NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9';pe=D.pefile.PE(str(exe),fast_load=True);base=pe.OPTIONAL_HEADER.ImageBase;rows=[];cr0=[]
    for sec in pe.sections:
        if not sec.Characteristics&0x20000000:continue
        raw=sec.get_data()
        for pos in hits(raw,bytes.fromhex('c1e2048993fc000000')):
            body=raw[max(0,pos-256):pos+96];origin=sec.VirtualAddress+max(0,pos-256);got=[]
            for at in hits(body,bytes.fromhex('488b1d')):
                slot=origin+at+7+struct.unpack_from('<i',body,at+3)[0]
                value=pe.get_qword_at_rva(slot)
                if value==base+0x419d0c0:got.append(dict(instruction_RVA=origin+at,GOT_RVA=slot,target_RVA=value-base))
            if got:rows.append(dict(shift_store_RVA=sec.VirtualAddress+pos,body_RVA=origin,body_hex=body.hex(),cpu_state_GOT=got,selector_store_seen=bytes.fromhex('66898b06010000') in body or bytes.fromhex('66898306010000') in body,CR0PE_test_seen=bytes.fromhex('f6838c01000001') in body))
        cr0.extend(sec.VirtualAddress+p for p in hits(raw,bytes.fromhex('f6838c01000001')))
    save('boot/release-CPU-layout.json',dict(exe=str(exe),exe_sha256=sha(exe),cpu_state_RVA=0x419d0c0,CS_base_offset=0xfc,CS_selector_offset=0x106,CR0_candidate_offset=0x18c,CS_store_candidates=rows,CR0_PE_test_RVAs=cr0,closed=len(rows)>=2 and all(r['selector_store_seen'] and r['CR0PE_test_seen'] for r in rows[:2]),scope='This release only; rebuilt profilers can have different layouts'))
    print('Bound blocks',len(rows),'CR0 tests',len(cr0));print(rows[:2])

if __name__=='__main__':main()
