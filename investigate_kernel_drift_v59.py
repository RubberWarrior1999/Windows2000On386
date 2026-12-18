"""Preserve final kernel drift and classic Windows event records, read-only."""
import hashlib,json,re,struct
from perf_storage_v59 import R,OUT,sha,locked_read
from recover_windows_v57x import FAT16,O
from perf_storage_objects_v59 import Memory

def events(raw):
    rows=[]
    for match in re.finditer(b'LfLe',raw):
        at=match.start()-4
        if at<0 or at+56>len(raw):continue
        size=struct.unpack_from('<I',raw,at)[0]
        if size<60 or at+size>len(raw) or struct.unpack_from('<I',raw,at+size-4)[0]!=size:continue
        record=raw[at:at+size];count=struct.unpack_from('<H',record,26)[0];start=struct.unpack_from('<I',record,36)[0]
        def string(pos):
            end=pos
            while end+2<=len(record) and record[end:end+2]!=b'\0\0':end+=2
            if end+2>len(record):raise ValueError('Unterminated string')
            return record[pos:end].decode('utf-16le'),end+2
        try:
            provider,_=string(56);strings=[]
            for _ in range(count):s,start=string(start);strings.append(s)
        except (ValueError,UnicodeError):continue
        if any('ntoskrnl' in s.lower() or 'sfc' in s.lower() for s in strings) or provider.lower() in ['winlogon','windows file protection']:
            rows.append(dict(offset=at,length=size,record=struct.unpack_from('<I',record,8)[0],time_generated=struct.unpack_from('<I',record,12)[0],event_id=hex(struct.unpack_from('<I',record,20)[0]),provider=provider,strings=strings))
    return rows

def main():
    case=OUT/'windows/am386-combined-resume';runtime=R/'reports/perf-v59-am386-combined-resume';disk=case/'vm/disk.img';protected=R/'reports/performance-v58/protected-am386-explorer';target=case/'KERNEL-DRIFT.json';assert not target.exists()
    records={};identities={}
    for label,path in [('initial_protected',protected/'disk.img'),('final_private',disk)]:
        with locked_read(path):
            fs=FAT16(path)
            try:
                selected=['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/SFC.DLL','/WINNT.1/DRIVER~1/I386/SP4.CAB']
                identities[label]={p:hashlib.sha256(fs.content(p)).hexdigest() for p in selected}
                records[label]={}
                for name in ['APPEVENT.EVT','SYSEVENT.EVT']:
                    raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/'+name);saved=case/(label+'-'+name);saved.write_bytes(raw)
                    records[label][name]=dict(SHA256=sha(saved),records=events(raw))
            finally:fs.close()
    r=json.loads((runtime/'result.json').read_text());ram=(runtime/'guest-ram.bin').read_bytes();mem=Memory(ram,int(r['CR3'],16));base=int(r['kernel_base'],16)
    loaded=mem.read(base,0x540);old=(O/'kernel-source.exe').read_bytes();differences=[dict(offset=i,source=old[i],RAM=loaded[i]) for i in range(len(loaded)) if old[i]!=loaded[i]]
    legacy=R/'installer-v19/ntoskrnl.exe';final=case/'NTOSKRNL-final-disk.exe';assert sha(final)==sha(legacy)
    report=dict(status='PERSISTENCE_BLOCKED_KERNEL_REPLACED_ON_PRIVATE_DISK',initial_and_final_identities=identities,final_matches_legacy_v19=True,legacy_path=str(legacy),legacy_SHA256=sha(legacy),RAM_header_compared_to_original=dict(bytes=len(loaded),differences=differences,whole_loaded_kernel_identity_not_proved_by_header=True),events=records,ISO_changed=False,protected_checkpoint_changed=False,production_promoted=False,next_obligation='Establish the writer and exact-file protection/recovery contract; retain protection and repair source/cache consistency on an independent copy, then repeat cold boot and prolonged validation.')
    target.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main()
