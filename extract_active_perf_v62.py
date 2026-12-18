"""Extract exact protected active-tree components, never mix installed trees."""
import hashlib,json
from perf_storage_v59 import R,sha,locked_read
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v62'
def main():
    folder=OUT/'active';folder.mkdir(parents=True,exist_ok=True);assert not (OUT/'active-inventory.json').exists();disk=R/'reports/performance-v58/protected-am386-explorer/disk.img';expected='832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88';rows=[]
    with locked_read(disk) as stream:
        assert hashlib.file_digest(stream,'sha256').hexdigest()==expected;fs=FAT16(disk)
        try:
            for name in ['NTOSKRNL.EXE','NTDLL.DLL','KERNEL32.DLL','USER32.DLL','GDI32.DLL','HAL.DLL','WIN32K.SYS','MSVCRT.DLL','VGA.DLL']:
                paths=[p for p in ['/WINNT.1/SYSTEM32/'+name,'/WINNT.1/SYSTEM32/DRIVERS/'+name] if p in fs.files];assert len(paths)==1,(name,paths);raw=fs.content(paths[0]);target=folder/name.lower()
                if target.exists():assert target.read_bytes()==raw,'Partial extraction identity changed'
                else:target.write_bytes(raw)
                pe=dependency('pefile').PE(data=raw);assert pe.OPTIONAL_HEADER.Magic==0x10b
                rows.append(dict(module=name.lower(),path=str(target),sha256=sha(target),guest_path=paths[0],format='PE',priority=100,projects=['win2000-386-plan'],image_base=pe.OPTIONAL_HEADER.ImageBase,entry_RVA=pe.OPTIONAL_HEADER.AddressOfEntryPoint))
        finally:fs.close()
    assert next(r['sha256'] for r in rows if r['module']=='kernel32.dll')=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    (OUT/'active-inventory.json').write_text(json.dumps(dict(source_disk=str(disk),source_SHA256=expected,scope='Installed WINNT.1 files of the protected Explorer checkpoint. Actual running identity must still be attested per boot; not the v19 drift disk or laboratory v57 variants.',images=rows),indent=2));print([(r['module'],r['sha256'][:12]) for r in rows])
if __name__=='__main__':main()
