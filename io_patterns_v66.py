"""Independent host expectation for the guest's fixed records."""
import hashlib
import struct

def fnv(raw):
    value=2166136261
    for byte in raw:value=((value^byte)*16777619)&0xffffffff
    return value

def record(local,seq,size,text):
    raw=bytearray(size)
    for i in range(size):
        v=((local+1)*0x9e3779b9+seq*size+i+0x660066)&0xffffffff
        v^=(v<<13)&0xffffffff;v^=v>>17;v^=(v<<5)&0xffffffff
        raw[i]=(65+v%26) if text else v>>24
        if text and i%64==63:raw[i]=10
    if text:raw[:32]=f'W66:{local:08X}{seq:08X}{fnv(raw[32:]):08X}:OK\n'.encode()
    else:raw[:16]=struct.pack('<4I',0x6636494f,local,seq,fnv(raw[16:]))
    return bytes(raw)

def cases():
    rows=[]
    for mode in range(3):
        for form in range(2):
            for size,blocks in zip([64,512,4096,16384],[320,48,8,2]):
                for through in range(2):
                    id=len(rows);local=id%16
                    rows.append(dict(id=id,mode=mode,form=form,size=size,blocks=blocks,through=through,
                        path=f'/B66{id:04X}.'+('TXT' if form else 'BIN'),
                        expected=b''.join(record(local,seq,size,form) for seq in range(blocks))))
    return rows

def inspect_disk(path):
    from recover_windows_v57x import FAT16
    fs=FAT16(path)
    try:
        rows=[];owned_clusters={};other=[]
        for case in cases():
            expected=case.pop('expected');name=case['path']
            if name not in fs.files:rows.append(dict(case,missing=True));continue
            raw=fs.content(name);mismatches=[i for i,(a,b) in enumerate(zip(expected,raw)) if a!=b]
            clusters=fs.clusters(fs.files[name]['cluster'])
            for cluster in clusters:owned_clusters.setdefault(cluster,[]).append(name)
            rows.append(dict(case,missing=False,bytes=len(raw),expected_bytes=len(expected),
                SHA256=hashlib.sha256(raw).hexdigest(),expected_SHA256=hashlib.sha256(expected).hexdigest(),
                exact_match=raw==expected,first_bad_offset=mismatches[0] if mismatches else min(len(raw),len(expected)) if len(raw)!=len(expected) else None,
                first_bad_actual=raw[mismatches[0]:mismatches[0]+16].hex() if mismatches else None,
                mismatching_bytes=len(mismatches)+abs(len(raw)-len(expected))))
        for name,entry in fs.files.items():
            if name.startswith('/B66') and name in {x['path'] for x in rows}:continue
            overlap=set(fs.clusters(entry['cluster'])).intersection(owned_clusters) if entry['cluster']>=2 else set()
            if overlap:other.append(dict(path=name,clusters=sorted(overlap)))
        second=fs.read(fs.base+(fs.res+fs.spf)*fs.bps,fs.spf*fs.bps)
        return dict(files=rows,all_expected_files_exact=len(rows)==48 and all(x.get('exact_match') for x in rows),
            FAT_copies_equal=second==fs.fat,crosslinked_owned_clusters={str(k):v for k,v in owned_clusters.items() if len(v)>1},
            other_files_sharing_owned_clusters=other,FAT_entry1=struct.unpack_from('<H',fs.fat,2)[0],
            extraction='Established FAT16 walker; independently regenerated expected records, byte comparison and SHA256')
    finally:fs.close()
