"""Restore only a disposable native-CPU control to the exact original kernel."""
import hashlib,json
from pathlib import Path
from recover_windows_v57x import VM,O,R,FAT16,install
from portable_arithmetic_proofs_v56 import dependency
def sha(data):return hashlib.sha256(data).hexdigest()
def main():
    source=R/'expanded/ntoskrnl.exe';original=source.read_bytes();assert sha(original)=='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152'
    fs=FAT16(VM/'disk.img')
    try:before=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')
    finally:fs.close()
    assert sha(before)=='9ed5a4527806344f1d878a5beec7a9deef1262bdc213fcc2e0a1929b4ccab7aa'
    folder=O/'native-original-control';folder.mkdir(exist_ok=True);(folder/'ntoskrnl.before.bin').write_bytes(before)
    pe=dependency('pefile').PE(data=original,fast_load=True);assert pe.verify_checksum()
    change=install(VM/'disk.img','/WINNT.1/SYSTEM32/NTOSKRNL.EXE',original)
    (O/'kernel-source.exe').write_bytes(original)
    record=dict(status='DISPOSABLE_NATIVE_CONTROL_PREPARED',changes=[change],original_kernel_sha256=sha(original),previous_kernel_sha256=sha(before),
        CPU='WinChip2A233 native only; not an Am386 deployment',purpose='Isolate original resource/data mapping from the expanded executable .386fix section',
        CR0_WP_disabled=False,original_page_permissions_modified=False,v57_arithmetic_or_diagnostic_changes=False,
        binding_behavior='Unrecognized original-kernel identity must take preserved native/fallback paths; no 386 helper admission',
        source_disk_modified=False,strict_reference_modified=False,ISO_modified=False)
    (O/'native-original-control.json').write_text(json.dumps(record,indent=2));print('ORIGINAL NATIVE KERNEL CONTROL READY',sha(original),flush=True)
if __name__=='__main__':main()
