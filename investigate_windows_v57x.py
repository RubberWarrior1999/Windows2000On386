"""Read-only recovery inventory. Never mount or write the retained disk."""
import hashlib,json,struct,shutil
from pathlib import Path
from prepare_resumed_v18 import FAT16
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension/windows-recovery';O.mkdir(parents=True,exist_ok=True)
DISK=R/'reports/movzx-v47/windows/486/disk.img'
def h(raw):return hashlib.sha256(raw).hexdigest()
def hive(raw):
    if raw[:4]!=b'regf':return dict(signature=raw[:4].hex(),valid_header=False)
    u=lambda off:struct.unpack_from('<I',raw,off)[0];checksum=0
    for off in range(0,0x1fc,4):checksum^=u(off)
    checksum=1 if checksum==0 else 0xfffffffe if checksum==0xffffffff else checksum
    bins=[];at=4096;end=4096+u(0x28)
    while at+32<=min(len(raw),end):
        size=u(at+8);ok=raw[at:at+4]==b'hbin' and u(at+4)==at-4096 and size>=4096 and size%4096==0 and at+size<=end
        if not ok:break
        bins.append(dict(offset=at,size=size));at+=size
    return dict(signature='regf',sequence=[u(4),u(8)],checksum_stored=hex(u(0x1fc)),checksum_expected=hex(checksum),
        valid_header=checksum==u(0x1fc) and u(4)==u(8),bins_bytes=u(0x28),bytes=len(raw),root_cell=u(0x24),bins_scanned=len(bins),all_bins_contiguous=at==end,first_bad_offset=None if at==end else at)
def main():
    fs=FAT16(DISK);rows=[];boot=[];configs=[]
    try:
        for name,entry in fs.files.items():
            upper=name.upper()
            if upper.endswith('/BOOT.INI') or upper in ['/NTLDR','/NTDETECT.COM']:
                raw=fs.content(name);boot.append(dict(path=name,bytes=len(raw),sha256=h(raw),text=raw.decode('ascii',errors='replace') if upper.endswith('BOOT.INI') else None))
            if '/SYSTEM32/CONFIG/' in upper and upper.rsplit('/',1)[1] in ['SYSTEM','SYSTEM.ALT','SYSTEM.SAV','SYSTEM.LOG','SOFTWARE','DEFAULT','SAM','SECURITY']:
                raw=fs.content(name);target=O/(name.strip('/').replace('/','_')+'.snapshot');target.write_bytes(raw)
                rows.append(dict(path=name,bytes=len(raw),sha256=h(raw),snapshot=str(target),registry=hive(raw)))
            if upper.endswith(('/SETUPACT.LOG','/SETUPERR.LOG')):
                raw=fs.content(name);(O/(name.strip('/').replace('/','_')+'.txt')).write_bytes(raw)
                configs.append(dict(path=name,tail=raw[-12000:].decode('utf-8',errors='replace')))
        report=dict(status='READ_ONLY_INVENTORY',source_disk=str(DISK),source_bytes=DISK.stat().st_size,boot=boot,hives=rows,setup_logs=configs,
            file_count=len(fs.files),free_host_bytes=shutil.disk_usage(R).free,source_disk_written=False,
            installed_roots=sorted({p.split('/')[1] for p in fs.files if p.upper().endswith('/SYSTEM32/NTOSKRNL.EXE')}))
        (O/'inventory.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        print(json.dumps(dict(boot=boot,hives=[dict(path=x['path'],**x['registry']) for x in rows],installed_roots=report['installed_roots'],free_host_GiB=report['free_host_bytes']/2**30),indent=2))
    finally:fs.close()
if __name__=='__main__':main()
