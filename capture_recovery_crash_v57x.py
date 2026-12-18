"""Disable automatic reboot only in the private guest's offline SYSTEM hive."""
import io,json,struct,sys,hashlib
from recover_windows_v57x import R,O,VM,FAT16,install
sys.path.insert(0,str(R/'reports/performance-v57/extension/infrastructure/hive-deps'))
from Registry import Registry
def main():
    fs=FAT16(VM/'disk.img')
    try:before=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
    finally:fs.close()
    hive=Registry.Registry(io.BytesIO(before));changes=[];after=bytearray(before)
    current=hive.open('Select').value('Current').value()
    for key in hive.root().subkeys():
        if not key.name().startswith('ControlSet'):continue
        try:value=key.subkey('Control').subkey('CrashControl').value('AutoReboot')
        except Registry.RegistryKeyNotFoundException:continue
        assert value.value_type()==Registry.RegDWord and value.value() in [0,1]
        record=value._vkrecord;assert record.raw_data_length() in [4,0x80000004]
        offset=record.data_offset();assert offset>=4096 and struct.unpack_from('<I',before,offset)[0]==value.value()
        struct.pack_into('<I',after,offset,0);changes.append(dict(key=key.name()+'\\Control\\CrashControl',offset=offset,before=value.value(),after=0))
    assert changes and any(r['key'].startswith('ControlSet%03d'%current) for r in changes)
    check=Registry.Registry(io.BytesIO(after))
    for row in changes:assert check.open(row['key']).value('AutoReboot').value()==0
    allowed={row['offset']+n for row in changes for n in range(4)};assert all(a==b or n in allowed for n,(a,b) in enumerate(zip(before,after)))
    folder=O/'crash-capture';folder.mkdir(exist_ok=True)
    with (folder/'SYSTEM.before').open('xb') as output:output.write(before)
    (folder/'SYSTEM.after').write_bytes(after)
    result=install(VM/'disk.img','/WINNT.1/SYSTEM32/CONFIG/SYSTEM',bytes(after))
    (folder/'manifest.json').write_text(json.dumps(dict(current_control_set=current,changes=changes,install=result,host_registry_opened=False,
        fault_detection_or_permissions_disabled=False,source_disk_changed=False,ISO_changed=False),indent=2));print('PRIVATE GUEST AUTO REBOOT DISABLED',changes,flush=True)
if __name__=='__main__':main()
