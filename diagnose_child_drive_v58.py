"""Bind the child-probe drive mistake to the actual disk, registry and source."""
import hashlib,json,sys
from recover_windows_v57x import FAT16,R
from investigate_boot_v58 import OUT
def main():
    sys.path.insert(0,str(R.parent/'nt4-386-audit'));from inspect_setup_registry import Hive
    case=OUT/'windows/checkpoint-applications';fs=FAT16(case/'vm/disk.img')
    try:
        raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');signature=fs.read(0x1b8,4);identity=signature+int(fs.base).to_bytes(8,'little');h=Hive(raw);values=h.values(h.key('MountedDevices'));drives={k:v['value'] for k,v in values.items() if k in ['\\DosDevices\\C:','\\DosDevices\\D:']}
    finally:fs.close()
    assert drives['\\DosDevices\\D:']==identity.hex() and drives['\\DosDevices\\C:']!=identity.hex()
    src=(OUT/'checkpoint-probes/applications.c').read_bytes();assert b'echo V58_CHILD_OK > C:' in src
    ramfile=R/'reports/v58-checkpoint-applications/guest-ram.bin';ram=ramfile.read_bytes();needle='echo V58_CHILD_OK > C:\\B58CMD.TXT'.encode('utf-16le');hits=[];pos=0
    while True:
        at=ram.find(needle,pos)
        if at<0:break
        hits.append(dict(physical_offset=at,text=needle.decode('utf-16le')));pos=at+len(needle)
    report=dict(status='PROBE_ASSUMED_C_BUT_ATTACHED_SYSTEM_VOLUME_IS_D',SYSTEM_SHA256=hashlib.sha256(raw).hexdigest(),disk_signature=signature.hex(),partition_offset=int.from_bytes(identity[4:],'little'),mounted_devices=drives,attached_volume_identity=identity.hex(),probe_source_SHA256=hashlib.sha256(src).hexdigest(),RAM_SHA256=hashlib.sha256(ram).hexdigest(),runtime_redirection_string_hits=hits,scope='Exact volume identity and hardcoded test path. Registry C maps the former loader disk, absent from the single-disk configuration. Corrected GetWindowsDirectory output and child exit status must be validated in a new run.',kernel_patch_changed=False)
    (OUT/'child-drive/diagnosis.json').write_text(json.dumps(report,indent=2));print(report['status'],flush=True)
if __name__=='__main__':main()
