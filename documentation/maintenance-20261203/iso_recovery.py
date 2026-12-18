"""Exact ISO recovery using only Python's standard library.

The base is independently compressed so recovery also works if the live ISO is
lost. Older media use sector-copy/literal streams, never executable patches.
"""
import argparse,gzip,hashlib,json,os,struct,tempfile
from contextlib import nullcontext
from pathlib import Path

HERE=Path(__file__).resolve().parent
PACK=HERE/'recovery'
MAGIC=b'W2KDELTA1\n'
SECTOR=2048

def sha_file(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):h.update(block)
    return h.hexdigest()

def write_json(path,value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def exact(f,n):
    data=f.read(n)
    if len(data)!=n:raise ValueError('Truncated recovery stream')
    return data

def emit(base_path,record,sink):
    h=hashlib.sha256();total=0
    def put(data):
        nonlocal total
        sink(data);h.update(data);total+=len(data)
    if record['kind']=='base':
        with gzip.open(PACK/record['archive'],'rb') as f:
            for b in iter(lambda:f.read(4*1024*1024),b''):put(b)
    else:
        base_context=nullcontext(base_path) if hasattr(base_path,'read') else Path(base_path).open('rb')
        with gzip.open(PACK/record['archive'],'rb') as f,base_context as base:
            if exact(f,len(MAGIC))!=MAGIC:raise ValueError('Wrong recovery format')
            header=json.loads(exact(f,struct.unpack('<I',exact(f,4))[0]))
            if header['sha256']!=record['sha256'] or header['base_sha256']!=record['base_sha256']:raise ValueError('Wrong patch identity')
            while True:
                tag=exact(f,1)
                if tag==b'E':
                    if f.read(1):raise ValueError('Unexpected trailing recovery data')
                    break
                if tag==b'C':
                    offset,length=struct.unpack('<QQ',exact(f,16))
                    if offset+length>os.fstat(base.fileno()).st_size:raise ValueError('Copy outside base')
                    base.seek(offset)
                    while length:
                        b=exact(base,min(length,4*1024*1024));put(b);length-=len(b)
                elif tag==b'L':
                    length=struct.unpack('<Q',exact(f,8))[0]
                    while length:
                        b=exact(f,min(length,4*1024*1024));put(b);length-=len(b)
                else:raise ValueError('Invalid recovery opcode')
    if total!=record['bytes'] or h.hexdigest()!=record['sha256']:raise ValueError('Reconstructed ISO hash/size mismatch')
    return dict(bytes=total,sha256=h.hexdigest())

def create():
    root=HERE.parent.parent;downloads=root.parent
    paths=sorted(downloads.glob('Windows 2000 - 386 installer v*.iso'))
    active=downloads/'Windows 2000 - 386 installer v43 experimental.iso'
    expected='b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'
    assert sha_file(active)==expected
    assert not (PACK/'manifest.json').exists(),'Recovery pack already created'
    PACK.mkdir(parents=True,exist_ok=True)
    base_bytes=active.read_bytes();index={}
    for pos in range(0,len(base_bytes),SECTOR):index.setdefault(hashlib.sha256(base_bytes[pos:pos+SECTOR]).digest(),pos)
    records=[]
    for source in paths:
        revision=int(source.name.split(' v')[1].split()[0].split('.')[0])
        rec=dict(revision=revision,original_path=str(source),filename=source.name,bytes=source.stat().st_size,sha256=sha_file(source))
        if source==active:
            rec.update(kind='base',archive='base-v43.bin.gz')
            with gzip.open(PACK/rec['archive'],'wb',compresslevel=3) as f:f.write(base_bytes)
        else:
            rec.update(kind='sector-delta',archive='v'+str(revision)+'.delta.gz',base_sha256=expected)
            with gzip.open(PACK/rec['archive'],'wb',compresslevel=3) as f,source.open('rb') as old:
                header=json.dumps(rec,sort_keys=True).encode();f.write(MAGIC+struct.pack('<I',len(header))+header)
                copy_offset=None;copy_length=0;literal=bytearray()
                def flush_copy():
                    nonlocal copy_offset,copy_length
                    if copy_length:f.write(b'C'+struct.pack('<QQ',copy_offset,copy_length))
                    copy_offset=None;copy_length=0
                def flush_literal():
                    if literal:f.write(b'L'+struct.pack('<Q',len(literal))+literal);literal.clear()
                for block in iter(lambda:old.read(SECTOR),b''):
                    offset=None
                    if copy_offset is not None:
                        nxt=copy_offset+copy_length
                        if base_bytes[nxt:nxt+len(block)]==block:offset=nxt
                    if offset is None:
                        pos=index.get(hashlib.sha256(block).digest())
                        if pos is not None and base_bytes[pos:pos+len(block)]==block:offset=pos
                    if offset is None:
                        flush_copy();literal.extend(block)
                        if len(literal)>=4*1024*1024:flush_literal()
                    else:
                        flush_literal()
                        if copy_offset is None:copy_offset=offset
                        elif copy_offset+copy_length!=offset:flush_copy();copy_offset=offset
                        copy_length+=len(block)
                flush_copy();flush_literal();f.write(b'E')
        rec['archive_sha256']=sha_file(PACK/rec['archive']);rec['archive_bytes']=(PACK/rec['archive']).stat().st_size
        result=emit(active,rec,lambda b:None);rec['roundtrip_verified']=result['sha256']==rec['sha256']
        records.append(rec);print('VERIFIED',revision,rec['archive_bytes'],flush=True)
    # Also prove the backup base independent of the live ISO.
    base=next(x for x in records if x['kind']=='base')
    emit(None,base,lambda b:None)
    manifest=dict(format='W2KDELTA1',scope='Windows 2000 project only',sector_bytes=SECTOR,base_revision=43,
        independent_base_archive=True,all_roundtrips_verified=all(x['roundtrip_verified'] for x in records),records=records,
        older_already_absent_revisions='v1-v25: historical sources/manifests retained; exact recovery not certified without their original input media')
    write_json(PACK/'manifest.json',manifest)
    print('RECOVERY_READY',len(records),'ISOs;',sum(x['archive_bytes'] for x in records),'archive bytes',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['create','list','restore','verify'])
    p.add_argument('--revision',type=int);p.add_argument('--output',type=Path);p.add_argument('--base',type=Path);a=p.parse_args()
    if a.command=='create':return create()
    manifest=json.loads((PACK/'manifest.json').read_text(encoding='utf-8'))
    if a.command=='list':
        for row in manifest['records']:print(row['revision'],row['filename'],row['sha256'])
        return
    row=next(x for x in manifest['records'] if x['revision']==a.revision)
    assert sha_file(PACK/row['archive'])==row['archive_sha256'],'Recovery archive checksum mismatch'
    base_row=next(x for x in manifest['records'] if x['kind']=='base')
    with tempfile.TemporaryFile() as scratch:
        base_path=a.base
        if row['kind']!='base':
            if base_path:
                assert sha_file(base_path)==row['base_sha256'],'Base ISO checksum mismatch'
            else:
                assert sha_file(PACK/base_row['archive'])==base_row['archive_sha256']
                emit(None,base_row,scratch.write);scratch.flush();scratch.seek(0)
                # Reuse an already verified anonymous stream, never a second ISO.
                base_path=scratch
        if a.command=='verify':
            result=emit(base_path,row,lambda b:None)
        else:
            if not a.output:raise ValueError('--output is required')
            output=a.output.resolve();output.parent.mkdir(parents=True,exist_ok=True)
            with output.open('xb') as f:result=emit(base_path,row,f.write)
        print('PASS',json.dumps(result))

if __name__=='__main__':main()
