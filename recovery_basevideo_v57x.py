"""Select the ordinary Windows /BASEVIDEO recovery path on the private disk."""
import io,json,sys
from recover_windows_v57x import R,O,VM,FAT16,install
sys.path.insert(0,str(R/'reports/performance-v57/extension/infrastructure/hive-deps'))
from Registry import Registry
def main():
    fs=FAT16(VM/'disk.img')
    try:before=fs.content('/BOOT.INI');system=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')
    finally:fs.close()
    text=before.decode('ascii');lines=[]
    for line in text.splitlines():
        if '="' in line:
            if '/basevideo' not in line.lower():line+=' /BASEVIDEO'
            if '/sos' not in line.lower():line+=' /SOS'
        lines.append(line)
    after=('\r\n'.join(lines)+'\r\n').encode('ascii');folder=O/'basevideo';folder.mkdir(exist_ok=True)
    (folder/'BOOT.INI.before').write_bytes(before);change=install(VM/'disk.img','/BOOT.INI',after)
    hive=Registry.Registry(io.BytesIO(system));current=hive.open('Select').value('Current').value();services=hive.open('ControlSet%03d\\Services'%current);drivers=[]
    for name in ['VgaSave','Vga','Cirrus','CL54xx','VideoPrt']:
        try:key=services.subkey(name)
        except Registry.RegistryKeyNotFoundException:continue
        drivers.append(dict(name=key.name(),values={v.name():v.value() for v in key.values() if v.name() in ['ImagePath','Start','Type','Group']}))
    (folder/'manifest.json').write_text(json.dumps(dict(change=change,video_services=drivers,source_disk_changed=False,ISO_changed=False,driver_bytes_changed=False),indent=2));print('BASEVIDEO PRIVATE CONTROL READY',drivers,flush=True)
if __name__=='__main__':main()
