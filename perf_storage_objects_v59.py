"""Frozen NT5 driver/device object evidence, with explicit structural limits."""
import hashlib,json,re,struct
from perf_storage_v59 import R,OUT,sha
from portable_arithmetic_proofs_v56 import dependency
KERNEL='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'

class Memory:
    def __init__(self,data,cr3):self.data=data;self.cr3=cr3
    def u(self,at):
        if not 0<=at<=len(self.data)-4:raise ValueError('Physical bounds')
        return struct.unpack_from('<I',self.data,at)[0]
    def read(self,va,n):
        if n<0 or va<0 or va+n>2**32:raise ValueError('Virtual bounds')
        result=bytearray()
        while n:
            pd=self.u((self.cr3&~4095)+(va>>22)*4)
            if not pd&1:raise ValueError('PDE unavailable')
            if pd&128:pa=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=self.u((pd&~4095)+((va>>12)&1023)*4)
                if not pt&1:raise ValueError('PTE unavailable; no guessed contents')
                pa=(pt&~4095)+(va&4095)
            count=min(n,4096-(va&4095))
            if pa+count>len(self.data):raise ValueError('Physical page unavailable')
            result+=self.data[pa:pa+count];va+=count;n-=count
        return bytes(result)
    def d(self,va):return struct.unpack('<I',self.read(va,4))[0]
    def name(self,va):
        length,maximum,pointer=struct.unpack('<HHI',self.read(va,8))
        if not 0<length<=maximum<=1024 or length%2:raise ValueError('Invalid UNICODE_STRING')
        return self.read(pointer,length).decode('utf-16le')

def inspect(label,result_path,ram_path):
    result=json.loads(result_path.read_text());assert result['stopped_snapshot'] and result['kernel_present'];ram=ram_path.read_bytes();mem=Memory(ram,int(result['CR3'],16));base=int(result['kernel_base'],16)
    source=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(source)==KERNEL;pe=dependency('pefile').PE(str(source));assert pe.get_data(0xcf920,12)==bytes.fromhex('8b35c015480081fec0154800')
    loaded_anchor=b'\x8b\x35'+struct.pack('<I',base+0x815c0)+b'\x81\xfe'+struct.pack('<I',base+0x815c0)
    assert mem.read(base+0xcf920,12)==loaded_anchor,'Different relocated kernel anchor'
    head=base+0x815c0;entry=mem.d(head);previous=head;seen=set();modules=[]
    while entry!=head:
        assert entry not in seen and len(seen)<256 and mem.d(entry+4)==previous;seen.add(entry)
        modules.append(dict(name=mem.name(entry+0x2c),base=mem.d(entry+0x18),size=mem.d(entry+0x20)));previous=entry;entry=mem.d(entry)
    assert mem.d(head+4)==previous
    starts={m['base']:m for m in modules};candidates=[];rejected=0
    for match in re.finditer(bytes.fromhex('0400a800'),ram):
        at=match.start()
        if at%4 or at+0xa8>len(ram):continue
        raw=ram[at:at+0xa8];d=lambda off:struct.unpack_from('<I',raw,off)[0]
        if d(12) not in starts or not 0<d(16)<=starts[d(12)]['size'] or (d(16)+4095)&~4095!=starts[d(12)]['size']:continue
        try:
            length,maximum,pointer=struct.unpack_from('<HHI',raw,28)
            if not 0<length<=maximum<=1024 or length%2:continue
            name=mem.read(pointer,length).decode('utf-16le')
            if not name.lower().startswith('\\driver\\'):continue
            major=[d(56+4*i) for i in range(28)]
            if not all(any(m['base']<=p<m['base']+m['size'] for m in modules) for p in major):continue
            devices=[];dev=d(4);chain=set();driver_va=None;complete=True
            while dev:
                if dev in chain or len(chain)>=256:raise ValueError('Device chain cycle/budget')
                chain.add(dev)
                try:obj=mem.read(dev,0xb8)
                except ValueError:complete=False;break
                kind,size=struct.unpack_from('<HH',obj);owner,nextdev,attached=struct.unpack_from('<III',obj,8)
                if kind!=3 or size<0xb8 or mem.read(owner,0xa8)!=raw:raise ValueError('Device owner/type does not match driver')
                if driver_va is not None and owner!=driver_va:raise ValueError('Device chain owner mismatch')
                driver_va=owner
                devices.append(dict(address=hex(dev),header_type=kind,size=size,driver=hex(owner),next=hex(nextdev),attached=hex(attached),flags=hex(struct.unpack_from('<I',obj,28)[0]),characteristics=hex(struct.unpack_from('<I',obj,32)[0]),device_type=struct.unpack_from('<I',obj,44)[0],stack_size=obj[48]))
                dev=nextdev
            candidates.append(dict(driver_name=name,module=starts[d(12)]['name'],physical=hex(at),driver_address=hex(driver_va) if driver_va else None,header_type=4,header_size=0xa8,module_base=hex(d(12)),module_size=d(16),major_functions_in_loaded_modules=True,device_chain_complete=complete,devices=devices))
        except (ValueError,UnicodeError,struct.error):rejected+=1
    boot_name=None
    if result.get('bugcheck',['0x0'])[0]=='0x7b':boot_name=mem.name(int(result['bugcheck'][1],16))
    return dict(label=label,RAM_SHA256=sha(ram_path),result_SHA256=sha(result_path),kernel_SHA256=KERNEL,loaded_modules=modules,structurally_validated_driver_candidates=candidates,rejected_candidates=rejected,boot_name=boot_name,scope='Present pages only. Type/size, module bounds, 28 dispatch pointers, UNICODE names and owner backlinks cross-checked. A missing candidate is not proof of an absent driver. This does not enumerate PnP resources, IRPs or the object namespace.',PnP_or_resource_enumeration_complete=False)

def main():
    folder=OUT/'storage-diagnosis';folder.mkdir(exist_ok=True);assert not (folder/'driver-device-objects.json').exists();protected=R/'reports/performance-v58/protected-am386-explorer'
    cases=[inspect('Am386 protected Explorer',protected/'observed-result.json',protected/'observed-guest-ram.bin')]
    run=R/'reports/perf-v59-dx2-4dps-observe-registers';cases.append(inspect('DX2 4DPS STOP',run/'result.json',run/'guest-ram.bin'))
    (folder/'driver-device-objects.json').write_text(json.dumps(dict(cases=cases,ISO_modified=False,guest_writes=False),indent=2))
    for case in cases:print(case['label'],[(d['driver_name'],len(d['devices']),d['device_chain_complete']) for d in case['structurally_validated_driver_candidates'] if any(x in d['driver_name'].lower() for x in ['atapi','disk','pci','ide'])],flush=True)

if __name__=='__main__':main()
