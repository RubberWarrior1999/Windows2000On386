"""Read-only storage diagnosis from frozen RAM and the protected SYSTEM hive."""
import json,struct,sys,hashlib
from recover_windows_v57x import R,O,FAT16
from investigate_boot_v58 import OUT
def main(label):
    folder=R/'reports'/label;b=json.loads((folder/'result.json').read_text());ram=(folder/'guest-ram.bin').read_bytes();cr3=int(b['CR3'],16)
    u=lambda x:struct.unpack_from('<I',ram,x)[0]
    def read(va,n):
        out=bytearray()
        while n:
            pd=u((cr3&~4095)+(va>>22)*4);assert pd&1
            if pd&128:pa=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=u((pd&~4095)+((va>>12)&1023)*4);assert pt&1;pa=(pt&~4095)+(va&4095)
            size=min(n,4096-(va&4095));out+=ram[pa:pa+size];va+=size;n-=size
        return bytes(out)
    diagnostic=dict(label=label,bugcheck=b['bugcheck'],RAM_sha256=hashlib.sha256(ram).hexdigest())
    if b['bugcheck'][0]=='0x7b':
        at=int(b['bugcheck'][1],16);length,maximum,pointer=struct.unpack('<HHI',read(at,8))
        if length<=maximum<=512 and length%2==0:diagnostic['boot_device_name']=read(pointer,length).decode('utf-16le')
    sys.path.insert(0,str(R.parent/'nt4-386-audit'));from inspect_setup_registry import Hive
    fs=FAT16(O/'native-functional-baseline/disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');h=Hive(raw)
    finally:fs.close()
    diagnostic['SYSTEM_sha256']=hashlib.sha256(raw).hexdigest();diagnostic['storage_services']={}
    for control in ['ControlSet001','ControlSet002']:
        for service in ['atapi','pciide','pciidex','intelide','siside','disk','partmgr']:
            path=control+'\\Services\\'+service
            try:values=h.values(h.key(path));diagnostic['storage_services'][path]={k:values[k]['value'] for k in ['Start','Type','Group','ImagePath'] if k in values}
            except (KeyError,StopIteration):diagnostic['storage_services'][path]=None
    target=OUT/'storage';target.mkdir(exist_ok=True);(target/(label+'.json')).write_text(json.dumps(diagnostic,indent=2));print(json.dumps(diagnostic,indent=2),flush=True)
if __name__=='__main__':main(sys.argv[1])
