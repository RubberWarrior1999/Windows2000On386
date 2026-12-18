"""Identify the visible fault from saved RAM, with explicitly recorded live pagefile reads."""
from pathlib import Path
import sys, struct, json, hashlib
R = Path(__file__).resolve().parents[2]
O = Path(__file__).resolve().parent
sys.path[:0] = [str(R.parent/'nt4-386-audit'), str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile, capstone
ram = (O/'guest-ram.bin').read_bytes()
runtime = json.loads((O/'runtime-v17.json').read_text())
proc = next(p for p in runtime['processes'] if p['name']=='setup.exe')
fs = FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
fallbacks = {}
u = lambda a: struct.unpack_from('<I',ram,a)[0]

def page(entry):
    if entry & 1 or entry & 0xc01 == 0x800:
        a = entry & ~4095
        assert a+4096 <= len(ram)
        return ram[a:a+4096]
    assert not entry & 0x400 and (entry >> 1) & 15 == 0 and entry >> 12
    index = entry >> 12
    if index not in fallbacks:
        saved = O/f'pagefile-{index:x}.bin'
        if saved.exists():
            fallbacks[index] = saved.read_bytes()
            assert len(fallbacks[index]) == 4096
            return fallbacks[index]
        clusters = fs.clusters(fs.files['/PAGEFILE.SYS']['cluster'])
        offset = index*4096
        k, rem = divmod(offset,fs.spc*fs.bps)
        assert rem+4096 <= fs.spc*fs.bps
        b = fs.read(fs.dataat+(clusters[k]-2)*fs.spc*fs.bps+rem,4096)
        (O/f'pagefile-{index:x}.bin').write_bytes(b)
        fallbacks[index] = b
    return fallbacks[index]

def read(v,n,pd=0x30000):
    result=b''
    while n:
        d=u(pd+4*(v>>22)); assert not d&128
        table=page(d)
        t=struct.unpack_from('<I',table,4*((v>>12)&1023))[0]
        k=min(n,4096-(v&4095))
        result+=page(t)[v&4095:(v&4095)+k];v+=k;n-=k
    return result

uv=lambda v,pd=0x30000:int.from_bytes(read(v,4,pd),'little')
try:
    pd=int(proc['pd'],16);ep=int(proc['eprocess'],16)
    peb=uv(ep+0x1b0);ldr=uv(peb+12,pd);head=ldr+12;at=uv(head,pd);loaded=[]
    for _ in range(150):
        if at==head:break
        b=read(at,0x34,pd)
        base,size=struct.unpack_from('<I',b,0x18)[0],struct.unpack_from('<I',b,0x20)[0]
        n=struct.unpack_from('<H',b,0x2c)[0];buf=struct.unpack_from('<I',b,0x30)[0];assert n<1000
        loaded.append(dict(name=read(buf,n,pd).decode('utf-16le'),base=base,size=size))
        at=int.from_bytes(b[:4],'little')
    address=0x6de8cb45
    owners=[m for m in loaded if m['base']<=address<m['base']+m['size']];assert len(owners)==1
    owner=owners[0];rva=address-owner['base']
    raw=fs.content('/WINNT.1/SYSTEM32/'+owner['name'].upper());(O/owner['name']).write_bytes(raw)
    pe=pefile.PE(data=raw);disk=pe.get_data(rva,4);memory=read(address,4,pd)
    checks=dict(bytes_match=memory==disk,loader_size_of_image=owner['size']==pe.OPTIONAL_HEADER.SizeOfImage)
    header_status='not_readable_from_saved_mapping'
    try:
        header=pefile.PE(data=read(owner['base'],4096,pd),fast_load=True)
        checks.update(checksum=header.OPTIONAL_HEADER.CheckSum==pe.OPTIONAL_HEADER.CheckSum,
                      timestamp=header.FILE_HEADER.TimeDateStamp==pe.FILE_HEADER.TimeDateStamp)
        header_status='read_and_compared'
    except (AssertionError, pefile.PEFormatError):
        pass
    assert all(checks.values())
    ins=next(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm(disk,address,count=1));assert ins.size==4
    digest=hashlib.sha256(raw).hexdigest()
    manifest=json.loads((R/'installer-v17/ntoskrnl.exe.manifest.json').read_text())
    covered=any(i.get('module',{}).get('sha256')==digest and i['rva']==rva and i['bytes']==disk.hex() for i in manifest['items'])
    report=dict(exception_code='0xc000001e',fault_address=hex(address),address_source='Current visible setup.exe Application Error dialog',
                process=proc,module=owner,rva=hex(rva),module_sha256=digest,checks=checks,bytes=disk.hex(),
                resident_header_status=header_status,
                instruction=ins.mnemonic+' '+ins.op_str,covered_in_v17=covered,loaded_modules=loaded,
                pagefile_pages_read=[hex(i) for i in fallbacks],read_only=True,
                limitation='Saved live RAM plus later live pagefile are not atomic; fallback pages are preserved.')
    (O/'fault-identification.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='loaded_modules'},indent=2))
finally:
    fs.close()
