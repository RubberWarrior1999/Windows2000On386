"""Match the private FAT boot sector's proven CHS divisor to XTIDE AH08."""
import struct
from v66_common import *
from prepare_movzx_windows_v47 import FAT16

def main():
    prior=read(O/'boot/XTIDE-primary-high/result.json');assert prior['boot_drive80_access_confirmed']
    words=prior['raw']['words'];heads=(words[4]>>8)+1;spt=words[3]&63;assert heads==128 and spt==63
    case=O/'boot/XTIDE-BPB';case.mkdir(exist_ok=False);fs=FAT16(PRIVATE)
    try:at=fs.base;before=fs.read(at,512)
    finally:fs.close()
    assert struct.unpack_from('<HH',before,24)==(63,16)
    # Real disassembly: div word ptr[bp+1A] at 7D69. The unchanged boot
    # sector uses this field to compute CHS, not the ATA physical geometry.
    assert before[0x169:0x16c]==bytes.fromhex('f7761a')
    after=bytearray(before);struct.pack_into('<H',after,26,heads)
    (case/'FAT-boot.before.bin').write_bytes(before);(case/'FAT-boot.after.bin').write_bytes(after)
    with PRIVATE.open('r+b') as f:f.seek(at);f.write(after);f.flush();os.fsync(f.fileno())
    save('boot/XTIDE-BPB/change.json',dict(partition_offset=at,before_SHA256=hashlib.sha256(before).hexdigest(),after_SHA256=hashlib.sha256(after).hexdigest(),SPT=spt,heads_before=16,heads_after=heads,physical_ATA_geometry_unchanged=True,boot_code_unchanged=True,change='BPB heads at partition+0x1A',disassembly='7D69: F7 76 1A div word ptr[bp+1A]',master_modified=False))
    print('Private BPB CHS divisor matched to verified XTIDE geometry',flush=True)

if __name__=='__main__':main()
