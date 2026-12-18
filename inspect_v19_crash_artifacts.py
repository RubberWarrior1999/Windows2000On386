"""Read FAT16 crash artifacts without mounting or modifying the live image."""
from pathlib import Path
import datetime, hashlib, json, re, struct, sys
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
iteration=int(sys.argv[1]) if len(sys.argv)>1 else 19
assert iteration in (18,19)
out=R/'reports'/('v'+str(iteration)+'-crash-artifacts-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
out.mkdir()
fs=FAT16(R/f'vm/windows2000-386-v{iteration}/windows2000-v{iteration}-2gb.img')
rows=[]
try:
    for path,e in fs.files.items():
        if not (path.endswith(('.DMP','.EVT')) or 'PAGEFILE' in path or path.endswith(('SETUPERR.LOG','SETUPACT.LOG'))):continue
        data=fs.content(path)
        row=dict(path=path,size=len(data),sha256=hashlib.sha256(data).hexdigest())
        if 'PAGEFILE' in path or path.endswith('.DMP'):
            row['first64']=data[:64].hex()
            if data[:8]==b'PAGEDUMP':
                row['dump_header']=dict(directory_table_base=hex(struct.unpack_from('<I',data,16)[0]),loaded_modules=hex(struct.unpack_from('<I',data,24)[0]),bugcheck=list(struct.unpack_from('<5I',data,40)))
            (out/(path.replace('/','_')+'.header')).write_bytes(data[:65536])
        elif path.endswith('.EVT'):
            (out/path.replace('/','_')).write_bytes(data)
        else:
            text=data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
            text=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',text)
            text=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$','[REDACTED]',text)
            row['tail']=text.splitlines()[-15:]
        rows.append(row)
finally:fs.close()
report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),read_only=True,live_snapshot_nonatomic=True,artifacts=rows)
(out/'report.json').write_text(json.dumps(report,indent=2))
print(json.dumps(dict(report=str(out/'report.json'),**report),indent=2))
