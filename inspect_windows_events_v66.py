"""Read only Win2k EVT records, with length/signature/range checks."""
import hashlib,json,struct
from recover_windows_v57x import FAT16
from reset_private_slot_v66 import SLOT
from storage_budget_v66 import OUT


def strings(raw,at,count):
    output=[]
    for _ in range(count):
        assert 0<=at<len(raw)
        end=at
        while end+1<len(raw) and raw[end:end+2]!=b'\0\0':end+=2
        assert end+1<len(raw);output.append(raw[at:end].decode('utf-16le',errors='replace'));at=end+2
    return output


def parse(raw):
    header=struct.unpack_from('<12I',raw);assert header[0]==header[11]==48 and raw[4:8]==b'LfLe'
    current,oldest=header[6],header[7];records=[]
    for off in range(48,len(raw)-60,4):
        if raw[off+4:off+8]!=b'LfLe':continue
        length,_,number,generated,written,event=struct.unpack_from('<6I',raw,off)
        if not 60<=length<=len(raw)-off or struct.unpack_from('<I',raw,off+length-4)[0]!=length:continue
        if not oldest<=number<current:continue
        record=raw[off:off+length];event_type,count=struct.unpack_from('<HH',record,24);str_off=struct.unpack_from('<I',record,36)[0]
        try:source,computer=strings(record,56,2);values=strings(record,str_off,count) if count else []
        except (ValueError,AssertionError):continue
        records.append(dict(number=number,generated_unix=generated,event_full_ID=event,event_ID=event&65535,event_type=event_type,source=source,strings=values,file_offset=off))
    unique={x['number']:x for x in records};assert len(unique)==len(records),'Duplicate active record number'
    return dict(header_current_record=current,header_oldest_record=oldest,record_span=current-oldest,records=sorted(records,key=lambda x:x['number']),
        all_active_records_found=len(records)==current-oldest,checks='ELF signature, mirrored record length, valid active record number interval, bounded Unicode source/string fields')


def main():
    case=OUT/'msvcrt-integration-r2/run02';fs=FAT16(SLOT/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT')
    finally:fs.close()
    result=parse(raw);result['event_file_SHA256']=hashlib.sha256(raw).hexdigest()
    result['selected']=[x for x in result['records'] if x['event_ID'] in (6005,6006,6008) or 'protect' in x['source'].lower()]
    (case/'native-System-events.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:v for k,v in result.items() if k!='records'},indent=2))


if __name__=='__main__':main()
