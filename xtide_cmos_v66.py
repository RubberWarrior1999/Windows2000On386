"""Disable only legacy BIOS HDD descriptors in the owned private CMOS.

The existing XTIDE option ROM supplies translated INT13 access. All firmware
changes are retained with before/after bytes and a verified AMI checksum.
"""
from v66_common import *

def main():
    folder=O/'boot/XTIDE-CMOS';folder.mkdir(exist_ok=False)
    path=PRIVATE.parent/'nvr/asus386.nvr';before=path.read_bytes();assert len(before)==128
    calculated=sum(before[0x10:0x2e])&65535;stored=int.from_bytes(before[0x2e:0x30],'big')
    assert calculated==stored,(hex(calculated),hex(stored))
    after=bytearray(before)
    for at in (0x12,0x19,0x1a):after[at]=0
    after[0x2e:0x30]=(sum(after[0x10:0x2e])&65535).to_bytes(2,'big')
    (folder/'asus386.before.nvr').write_bytes(before);(folder/'asus386.after.nvr').write_bytes(after)
    save('boot/XTIDE-CMOS/change.json',dict(path=str(path),before_SHA256=sha(folder/'asus386.before.nvr'),after_SHA256=sha(folder/'asus386.after.nvr'),changes=[dict(offset=hex(n),before=a,after=b) for n,(a,b) in enumerate(zip(before,after)) if a!=b],checksum_original_valid=True,checksum=sum(after[0x10:0x2e])&65535,disk_image_modified=False,firmware_only=True,master_modified=False))
    path.write_bytes(after);assert path.read_bytes()==bytes(after)
    print('Private legacy HDD descriptors disabled; CMOS checksum valid',flush=True)

if __name__=='__main__':main()
