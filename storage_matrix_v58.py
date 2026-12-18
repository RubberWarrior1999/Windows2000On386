"""Read-only exact-version comparison of stopped boot cases and storage state."""
import json,hashlib,struct,sys
from recover_windows_v57x import R,O,FAT16
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency
def main():
    raw=(O/'kernel-source.exe').read_bytes();sha=hashlib.sha256(raw).hexdigest();assert sha=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    pe=dependency('pefile').PE(data=raw);assert pe.get_data(0xcf920,12)==bytes.fromhex('8b35c015480081fec0154800')
    sys.path.insert(0,str(R.parent/'nt4-386-audit'));from inspect_setup_registry import Hive
    rows=[]
    for label in ['am386-chs-extended-long','dx2-chs-extended','dx4-chs-extended','am5x86-chs-extended','dx2-chs-extended-isa','dx2-chs-extended-ami471']:
        case=OUT/'windows'/label
        if not (case/'result.json').exists():continue
        b=json.loads((case/'result.json').read_text());plan=json.loads((case/'plan.json').read_text());row=dict(label=label,result_sha256=hashlib.sha256((case/'result.json').read_bytes()).hexdigest(),bugcheck=b.get('bugcheck'),config=plan['config'],config_sha256=plan['config_sha256'],CMOS=plan.get('CMOS'),source_disk_sha256=plan['source_checkpoint_sha256'])
        fs=FAT16(case/'vm/disk.img')
        try:
            hive=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');h=Hive(hive);row['SYSTEM_sha256']=hashlib.sha256(hive).hexdigest();row['boot_ini']=fs.content('/BOOT.INI').decode(errors='replace')
            row['binaries']={n:hashlib.sha256(fs.content(n)).hexdigest() for n in ['/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/VGA.DLL','/WINNT.1/SYSTEM32/DRIVERS/ATAPI.SYS','/WINNT.1/SYSTEM32/DRIVERS/PCI.SYS','/WINNT.1/SYSTEM32/DRIVERS/PCIIDE.SYS','/WINNT.1/SYSTEM32/DRIVERS/PCIIDEX.SYS'] if n in fs.files}
            def tree(path,depth=2):
                try:off=h.key(path)
                except (KeyError,StopIteration):return None
                def visit(off,d):
                    v={k:r['value'] for k,r in h.values(off).items()};at=h.cell(off)
                    if d and h.u32(at+0x14):v['_children']={h.name(c):visit(c,d-1) for c in h.index(h.u32(at+0x1c))}
                    return v
                return visit(off,depth)
            row['registry']={s:tree(s) for s in ['Select']+['ControlSet001\\'+s for s in ['Services\\atapi','Services\\pciide','Services\\PCI','Services\\disk','Control\\CriticalDeviceDatabase','Enum\\PCI']]}
        finally:fs.close()
        ramfile=R/'reports'/('v58-'+label)/'guest-ram.bin'
        if ramfile.exists() and b.get('kernel_present'):
            ram=ramfile.read_bytes();cr3=int(b['CR3'],16);u=lambda a:struct.unpack_from('<I',ram,a)[0]
            def read(va,n):
                out=bytearray()
                while n:
                    pd=u((cr3&~4095)+(va>>22)*4);assert pd&1
                    if pd&128:pa=(pd&0xffc00000)+(va&0x3fffff)
                    else:pt=u((pd&~4095)+((va>>12)&1023)*4);assert pt&1;pa=(pt&~4095)+(va&4095)
                    take=min(n,4096-(va&4095));out+=ram[pa:pa+take];va+=take;n-=take
                return bytes(out)
            d=lambda va:struct.unpack('<I',read(va,4))[0]
            def name(a):
                n,m,p=struct.unpack('<HHI',read(a,8));assert 0<n<=m<=1024;return read(p,n).decode('utf-16le')
            try:
                head=int(b['kernel_base'],16)+0x815c0;entry=d(head);previous=head;seen=set();modules=[]
                while entry!=head:
                    assert entry not in seen and len(seen)<256 and d(entry+4)==previous;seen.add(entry)
                    modules.append(dict(name=name(entry+0x2c),base=hex(d(entry+0x18)),size=d(entry+0x20)));previous=entry;entry=d(entry)
                assert d(head+4)==previous;row['loaded_modules']=modules
            except (AssertionError,struct.error,UnicodeError) as e:row['module_read_incomplete']=str(type(e).__name__)
            row['RAM_sha256']=hashlib.sha256(ram).hexdigest()
        rows.append(row)
    result=dict(status='CONTROLLED_CASES_READ_ONLY_CAUSE_OPEN',kernel_sha256=sha,list_head_evidence_RVA=0xcf920,list_head_RVA=0x815c0,cases=rows,VGA_changed_to_fix_storage=False,hardware_resource_registers_not_captured=True,conclusion='4DPS CPUs fail before VGA; ISA addition does not resolve; ami471 is blocked by CMOS before NT; no storage fix certified')
    (OUT/'storage/comparison-matrix.json').write_text(json.dumps(result,indent=2,default=lambda x:x.hex() if isinstance(x,bytes) else str(x)));print(json.dumps([dict(label=r['label'],STOP=r['bugcheck'],modules=[m['name'] for m in r.get('loaded_modules',[])],module_error=r.get('module_read_incomplete')) for r in rows],indent=2),flush=True)
if __name__=='__main__':main()
