"""Create a conventional checksum-valid AT CMOS only in the stopped private VM."""
import struct,json
from pathlib import Path
from recover_windows_v57x import VM,O,h
def main():
    path=VM/'nvr/486sp3g.nvr';before=path.read_bytes();assert len(before)==128
    target=bytearray(128);target[:14]=before[:14];target[0x0a]=0x26;target[0x0b]=2;target[0x0d]=0x80
    target[0x10]=0x40;target[0x12]=0xff;target[0x14]=0x2d
    struct.pack_into('<HHH',target,0x15,640,31744,0x2f2f)
    for start,cylinders,heads,sectors in [(0x1b,306,4,17),(0x24,4390,16,63)]:
        struct.pack_into('<HBH',target,start,cylinders,heads,65535);target[start+5]=8 if heads>8 else 0
        struct.pack_into('<HB',target,start+6,cylinders,sectors)
    struct.pack_into('<H',target,0x30,31744);target[0x32]=0x20
    checksum=sum(target[0x10:0x2e])&65535;target[0x2e:0x30]=checksum.to_bytes(2,'big')
    backup=O/'486sp3g.invalid-cmos.snapshot'
    if not backup.exists():backup.write_bytes(before)
    path.write_bytes(target);(O/'cmos-repair.json').write_text(json.dumps(dict(before_sha256=h(before),after_sha256=h(target),checksum=hex(checksum),
        changes='Conventional AT equipment/memory and user-defined disk geometry; firmware behavior still requires boot verification',
        experimental_configuration=True,source_NVR_modified=False,source_disk_modified=False,ISO_modified=False),indent=2))
    print('PRIVATE CMOS CHECKSUM',hex(checksum),'boot verification required')
if __name__=='__main__':main()
