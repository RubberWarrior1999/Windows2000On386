"""Use original same-build graphics only on the private native CPU control."""
import hashlib,json
from recover_windows_v57x import R,O,VM,FAT16,install
from portable_arithmetic_proofs_v56 import dependency
def main():
    pefile=dependency('pefile');folder=O/'native-graphics';folder.mkdir(exist_ok=True)
    fs=FAT16(VM/'disk.img');plans=[]
    try:
        for name,guest in [('win32k.sys','/WINNT.1/SYSTEM32/WIN32K.SYS'),('vga.dll','/WINNT.1/SYSTEM32/VGA.DLL'),('videoprt.sys','/WINNT.1/SYSTEM32/DRIVERS/VIDEOPRT.SYS')]:
            source=R/'expanded'/name;raw=source.read_bytes();before=fs.content(guest);a=pefile.PE(data=before);b=pefile.PE(data=raw)
            assert a.FILE_HEADER.TimeDateStamp==b.FILE_HEADER.TimeDateStamp,(name,'build mismatch')
            assert b.verify_checksum()
            (folder/(name+'.before')).write_bytes(before);plans.append((guest,raw))
    finally:fs.close()
    changes=[install(VM/'disk.img',name,raw) for name,raw in plans]
    (folder/'manifest.json').write_text(json.dumps(dict(status='PRIVATE_NATIVE_SAME_BUILD_GRAPHICS_CONTROL',changes=changes,
        native_CPU_only=True,source_disk_changed=False,ISO_changed=False,strict_reference_changed=False,diagnostic_shortened=False),indent=2))
    print('SAME-BUILD NATIVE GRAPHICS CONTROL INSTALLED',flush=True)
if __name__=='__main__':main()
