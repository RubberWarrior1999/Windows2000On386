"""Install the separately verified section split in the disposable boot VM."""
import hashlib,json,struct
from pathlib import Path
from recover_windows_v57x import R,O,VM,FAT16,install
from portable_arithmetic_proofs_v56 import dependency
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    folder=O/'section-repair';report=json.loads((folder/'manifest.json').read_text());raw=Path(report['output']).read_bytes();assert sha(raw)==report['output_sha256']
    fs=FAT16(VM/'disk.img')
    try:
        before=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE');win=fs.content('/WINNT.1/SYSTEM32/WIN32K.SYS');flt=fs.content('/WINNT.1/SYSTEM32/DRIVERS/FLTMGR.SYS')
    finally:fs.close()
    assert sha(before)=='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152'
    graph=json.loads((R/'installer-v41/graphics.json').read_text());meta=next(x for x in graph['modules'] if x['module']=='win32k.sys');assert sha(win)==meta['sha256']
    pefile=dependency('pefile');p=pefile.PE(data=win);at=meta['cas_extension']['checksum_pair_rvas']['ntoskrnl.exe'];off=p.get_offset_from_rva(at);old=struct.unpack_from('<II',win,off);assert old[0]^old[1]==0xffffffff
    repaired=bytearray(win);struct.pack_into('<II',repaired,off,report['checksum'],report['checksum']^0xffffffff)
    assert pefile.PE(data=bytes(repaired)).verify_checksum()
    # This disk contains the native FLTMGR, not the v41 detoured image. Never
    # import selector offsets from another version or patch a guessed binding.
    assert sha(flt)=='a8382b636bc966228000c7c59323903638e005154f02e00f408e64050179a7a9'
    (folder/'win32k.before.bin').write_bytes(win);(folder/'win32k.sys').write_bytes(repaired)
    changes=[install(VM/'disk.img','/WINNT.1/SYSTEM32/NTOSKRNL.EXE',raw),install(VM/'disk.img','/WINNT.1/SYSTEM32/WIN32K.SYS',bytes(repaired))]
    (O/'kernel-source.exe').write_bytes(raw)
    (folder/'installation.json').write_text(json.dumps(dict(status='PRIVATE_NATIVE_BOOT_CONTROL_ONLY',changes=changes,win32k_pair_RVA=at,
        checksum_complement_valid=True,WIN32K_PE_checksum_preserved=True,native_FLTMGR_sha256=sha(flt),FLTMGR_changed=False,
        source_disk_changed=False,ISO_changed=False,CPU='WinChip2A native recovery only',experimental_v57_arithmetic=False,diagnostic_shortened=False),indent=2))
    print('PRIVATE SECTION REPAIR AND WIN32K IDENTITY INSTALLED',flush=True)
if __name__=='__main__':main()
