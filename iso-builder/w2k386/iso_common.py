"""Read-only ISO sources and namespace helpers adapted from Win9xOn386.

The legacy floppy master below is retained as upstream reference; Windows
2000 uses w2k386.media.master and its original no-emulation NT boot entry.
"""
from pathlib import Path
import hashlib,io,struct,threading
from .util import sha,digest,relative_name,write_json

def logical(path):
    return '/'.join(p.rsplit(';',1)[0] for p in path.lstrip('/').split('/'))

def check_volume(source):
    source=Path(source)
    with source.open('rb') as f:
        for block in range(16,256):
            f.seek(block*2048);raw=f.read(2048)
            if len(raw)!=2048 or raw[1:6]!=b'CD001':break
            if raw[0]==1:
                little=struct.unpack_from('<I',raw,80)[0];big=struct.unpack_from('>I',raw,84)[0]
                if little!=big or little*2048>source.stat().st_size:raise ValueError('Original ISO is truncated or its volume-size fields disagree')
                return
    raise ValueError('ISO9660 primary volume descriptor not found')

def read_extent(stream,offset,length):
    stream.seek(offset);raw=stream.read(length)
    if len(raw)!=length:raise ValueError('Truncated ISO extent')
    return raw

def extent_hash(stream,offset,length):
    stream.seek(offset);h=hashlib.sha256();left=length
    while left:
        raw=stream.read(min(left,1024*1024))
        if not raw:raise ValueError('Truncated ISO extent')
        h.update(raw);left-=len(raw)
    return h.hexdigest()

def snapshot(source,work,profile,boot_image=None,log=print):
    import pycdlib
    source=Path(source);work=Path(work);check_volume(source);iso=pycdlib.PyCdlib();iso.open(str(source))
    records={};pvd_records={};iso_dirs=set();joliet_dirs=set();critical=profile['cabinet_directory'].casefold()
    try:
        with source.open('rb') as stream:
            for parent,dirs,files in iso.walk(iso_path='/'):
                iso_dirs.add(parent)
                for leaf in files:
                    path=parent.rstrip('/')+'/'+leaf;rec=iso.get_record(iso_path=path)
                    if not 0<=rec.data_length<=0xffffffff or rec.extent_location()*2048+rec.data_length>source.stat().st_size:raise ValueError('Invalid or truncated source extent: '+path)
                    row=dict(iso_path=path,logical=logical(path),bytes=rec.data_length,offset=rec.extent_location()*2048,joliet_paths=[])
                    relative_name(row['logical']);row['sha256']=extent_hash(stream,row['offset'],row['bytes']);records[path]=row;pvd_records[id(rec)]=path
            if iso.has_joliet():
                for parent,dirs,files in iso.walk(joliet_path='/'):
                    joliet_dirs.add(parent)
                    for leaf in files:
                        path=parent.rstrip('/')+'/'+leaf;rec=iso.get_record(joliet_path=path);candidates=[]
                        if rec.inode:
                            candidates=[pvd_records[id(link)] for link,pvd in rec.inode.linked_records if pvd and id(link) in pvd_records]
                        if not candidates:
                            # Boot-catalog records can be represented without
                            # an ordinary shared inode by the library reader.
                            candidates=[p for p,row in records.items() if row['offset']==rec.extent_location()*2048 and row['bytes']==rec.data_length]
                        candidates=[p for p in candidates if records[p]['bytes']==rec.data_length]
                        exact=[p for p in candidates if logical(p).casefold()==path.lstrip('/').casefold()]
                        if exact:candidates=exact
                        else:
                            unmodified=[p for p in candidates if logical(p).split('/')[0].casefold()!=critical]
                            if unmodified:candidates=unmodified
                            elif any(logical(p).lower().endswith(('.cab','.bin')) for p in candidates):raise ValueError('Ambiguous changed namespace alias: '+path)
                        if not candidates:raise ValueError('Joliet file has no certified primary alias: '+path)
                        chosen=sorted(candidates)[0]
                        if extent_hash(stream,rec.extent_location()*2048,rec.data_length)!=records[chosen]['sha256']:raise ValueError('Namespace payload mismatch: '+path)
                        records[chosen]['joliet_paths'].append(path)
            else:
                joliet_dirs={d.rsplit(';',1)[0] for d in iso_dirs}
                for row in records.values():row['joliet_paths']=['/'+row['logical']]
            boot=profile['boot'];length=boot['bytes']
            if boot_image is not None or boot.get('external_asset_required'):
                if boot_image is None:raise ValueError('This source needs your separately supplied startup floppy')
                data=Path(boot_image).read_bytes()
            else:
                entry=iso.eltorito_boot_catalog.initial_entry
                if entry.boot_media_type!=boot['media']:raise ValueError('Unexpected source boot medium')
                data=read_extent(stream,entry.load_rba*2048,length)
            if len(data)!=length or sha(data)!=boot['sha256']:raise ValueError('Startup floppy identity mismatch')
            path=work/'startup.img'
            with path.open('xb') as out:out.write(data)
        result=dict(format='win9xon386-source-map-v1',source=str(source.resolve()),iso_directories=sorted(iso_dirs),joliet_directories=sorted(joliet_dirs),files=list(records.values()),boot=dict(boot,path='startup.img'))
        write_json(work/'SOURCE-MAP.json',result);log('Source namespaces verified: %d primary files'%len(records));return result
    finally:iso.close()

class Slice(io.RawIOBase):
    def __init__(self,source,offset,length,lock):
        self.source=source;self.offset=offset;self.length=length;self.position=0;self.lock=lock
    def readable(self):return True
    def seekable(self):return True
    def tell(self):return self.position
    def seek(self,offset,whence=0):
        target=offset if whence==0 else self.position+offset if whence==1 else self.length+offset if whence==2 else -1
        if not 0<=target<=self.length:raise ValueError('Seek outside ISO slice')
        self.position=target;return target
    def read(self,size=-1):
        size=self.length-self.position if size is None or size<0 else min(size,self.length-self.position)
        with self.lock:
            self.source.seek(self.offset+self.position);raw=self.source.read(size)
        if len(raw)!=size:raise ValueError('Truncated source slice')
        self.position+=len(raw);return raw

def master(manifest,overrides,work,output,volume,epoch,log=print,budget=lambda n:None):
    import pycdlib
    from .fixed_dates import configure
    work=Path(work);output=Path(output);partial=output.with_suffix(output.suffix+'.partial')
    if output.exists() or partial.exists():raise ValueError('A new ISO output path is required')
    budget(sum(row['bytes'] for row in manifest['files'])+8*1024*1024)
    metadata=configure(epoch);iso=pycdlib.PyCdlib();iso.new(interchange_level=3,joliet=3,vol_ident=volume)
    expected={};aliases=[];reserved={'/BOOT386.IMG;1','/BOOT386.CAT;1'};jreserved={'/BOOT386.IMG','/BOOT386.CAT'}
    if reserved&{r['iso_path'] for r in manifest['files']} or any(j in jreserved for r in manifest['files'] for j in r['joliet_paths']):raise ValueError('Reserved boot path collision')
    try:
        for path in sorted(set(manifest['iso_directories'])-{'/'},key=lambda p:(p.count('/'),p)):iso.add_directory(iso_path=path)
        for path in sorted(set(manifest['joliet_directories'])-{'/'},key=lambda p:(p.count('/'),p)):iso.add_directory(joliet_path=path)
        with Path(manifest['source']).open('rb') as source:
            lock=threading.RLock()
            for row in sorted(manifest['files'],key=lambda r:r['iso_path']):
                path=row['iso_path'];payload=overrides.get(path)
                if payload:
                    payload=Path(payload);iso.add_file(str(payload),iso_path=path);identity=dict(bytes=payload.stat().st_size,sha256=digest(payload))
                else:
                    iso.add_fp(Slice(source,row['offset'],row['bytes'],lock),row['bytes'],iso_path=path);identity=dict(bytes=row['bytes'],sha256=row['sha256'])
                expected['iso_path',path]=identity
                for name in row['joliet_paths']:aliases.append((path,name));expected['joliet_path',name]=identity
            startup=work/manifest['boot']['path'];iso.add_file(str(startup),iso_path='/BOOT386.IMG;1',joliet_path='/BOOT386.IMG')
            iso.add_eltorito('/BOOT386.IMG;1',bootcatfile='/BOOT386.CAT;1',joliet_bootcatfile='/BOOT386.CAT',media_name='floppy',boot_load_size=manifest['boot']['bytes']//512,boot_load_seg=manifest['boot']['load_segment'],boot_info_table=False)
            for path,name in aliases:iso.add_hard_link(iso_old_path=path,joliet_new_path=name)
            progress=[-10]
            def update(done,total,*args):
                percent=int(done*100/total)
                if percent>=progress[0]+10:log('ISO write: %d%%'%percent);progress[0]=percent;budget(0)
            with partial.open('xb') as out:iso.write_fp(out,blocksize=1024*1024,progress_cb=update)
    finally:iso.close()
    check=pycdlib.PyCdlib();check.open(str(partial))
    try:
        with partial.open('rb') as source:
            for (namespace,path),identity in expected.items():
                rec=check.get_record(**{namespace:path})
                if rec.data_length!=identity['bytes'] or extent_hash(source,rec.extent_location()*2048,rec.data_length)!=identity['sha256']:raise ValueError('ISO readback mismatch: '+path)
            initial=check.eltorito_boot_catalog.initial_entry
            if initial.boot_media_type!=2 or initial.load_segment!=manifest['boot']['load_segment'] or initial.sector_count!=manifest['boot']['load_sectors']:raise ValueError('Floppy boot parameters changed')
            boot=read_extent(source,initial.load_rba*2048,manifest['boot']['bytes'])
            if sha(boot)!=manifest['boot']['sha256']:raise ValueError('Startup floppy readback mismatch')
            rec=check.get_record(iso_path='/BOOT386.CAT;1');cat=read_extent(source,rec.extent_location()*2048,2048)
            if cat[30:32]!=b'\x55\xaa' or sum(struct.unpack('<16H',cat[:32]))&65535 or cat[32:34]!=b'\x88\x02':raise ValueError('Invalid floppy El Torito catalog')
            if struct.unpack_from('<I',cat,40)[0]!=initial.load_rba:raise ValueError('Boot catalog address mismatch')
    finally:check.close()
    partial.rename(output)
    return dict(bytes=output.stat().st_size,sha256=digest(output),source_files=len(manifest['files']),namespace_paths_checked=len(expected),original_primary_and_Joliet_aliases_preserved=True,all_payload_hashes_verified=True,startup_image_exact=True,metadata=metadata)
