"""ISO9660/Joliet mastering with the source NT no-emulation boot image."""
from pathlib import Path
import struct,threading,io
from .util import digest,sha,write_json
from .fixed_dates import configure
from .iso_common import check_volume,read_extent,extent_hash,Slice,logical,snapshot as original_snapshot
def snapshot(source,work,profile,log=print):
    import pycdlib
    result=original_snapshot(source,work,profile,None,log)
    cd=pycdlib.PyCdlib();cd.open(str(source))
    try:
        if cd.eltorito_boot_catalog.initial_entry.boot_media_type!=0:raise ValueError('Windows 2000 requires its original no-emulation boot entry')
        result['volume_id']=cd.pvd.volume_identifier.decode('ascii').rstrip()
        result['boot']['platform_id']=cd.eltorito_boot_catalog.validation_entry.platform_id
    finally:cd.close()
    write_json(Path(work)/'SOURCE-MAP.json',result)
    return result
def master(manifest,overrides,work,output,epoch,log=print,budget=lambda n:None):
    import pycdlib
    work,output=Path(work),Path(output);partial=output.with_suffix(output.suffix+'.partial')
    if output.exists() or partial.exists():raise ValueError('Choose a new ISO output')
    budget(sum(r['bytes'] for r in manifest['files'])+16*1024*1024)
    metadata=configure(epoch);cd=pycdlib.PyCdlib()
    # Source Microsoft media uses identifiers such as $OEM$, DIRECT~1 and
    # MQC.QUE. Level 4 permits their exact identifiers; the primary descriptor
    # remains ISO9660 version 1, alongside Joliet and the enhanced descriptor.
    cd.new(interchange_level=4,joliet=3,vol_ident=manifest['volume_id'])
    reserved={'/W2KBOOT.BIN;1','/W2KBOOT.CAT;1'};jreserved={'/W2KBOOT.BIN','/W2KBOOT.CAT'}
    if reserved&{r['iso_path'] for r in manifest['files']} or any(j in jreserved for r in manifest['files'] for j in r['joliet_paths']):raise ValueError('Reserved mastering path already exists')
    expected={};aliases=[]
    try:
        for p in sorted(set(manifest['iso_directories'])-{'/'},key=lambda p:(p.count('/'),p)):cd.add_directory(iso_path=p)
        for p in sorted(set(manifest['joliet_directories'])-{'/'},key=lambda p:(p.count('/'),p)):cd.add_directory(joliet_path=p)
        with Path(manifest['source']).open('rb') as source:
            lock=threading.RLock()
            for row in sorted(manifest['files'],key=lambda r:r['iso_path']):
                path=row['iso_path'];payload=overrides.get(path)
                if payload:
                    payload=Path(payload);cd.add_file(str(payload),iso_path=path)
                    identity=dict(bytes=payload.stat().st_size,sha256=digest(payload))
                else:
                    if row.get('is_added'):raise ValueError('Added ISO file has no verified payload')
                    cd.add_fp(Slice(source,row['offset'],row['bytes'],lock),row['bytes'],iso_path=path)
                    identity=dict(bytes=row['bytes'],sha256=row['sha256'])
                expected['iso_path',path]=identity
                for name in row['joliet_paths']:aliases.append((path,name));expected['joliet_path',name]=identity
            boot=manifest['boot'];startup=work/boot['path']
            cd.add_file(str(startup),iso_path='/W2KBOOT.BIN;1',joliet_path='/W2KBOOT.BIN')
            cd.add_eltorito('/W2KBOOT.BIN;1',bootcatfile='/W2KBOOT.CAT;1',joliet_bootcatfile='/W2KBOOT.CAT',media_name='noemul',boot_load_size=boot['load_sectors'],boot_load_seg=boot['load_segment'],platform_id=boot.get('platform_id',0),boot_info_table=False)
            for path,name in aliases:cd.add_hard_link(iso_old_path=path,joliet_new_path=name)
            last=[-10]
            def progress(done,total,*a):
                percent=int(done*100/total)
                if percent>=last[0]+5:log('ISO '+str(percent)+'%');last[0]=percent;budget(0)
            with partial.open('xb') as target:
                cd.write_fp(target,blocksize=1024*1024,progress_cb=progress)
                target.flush()
                import os
                os.fsync(target.fileno())
    finally:cd.close()
    check=pycdlib.PyCdlib();check.open(str(partial))
    try:
        observed=set()
        for namespace in ['iso_path','joliet_path']:
            for parent,dirs,files in check.walk(**{namespace:'/'}):
                observed.update((namespace,parent.rstrip('/')+'/'+leaf) for leaf in files)
        extra={('iso_path','/W2KBOOT.BIN;1'),('iso_path','/W2KBOOT.CAT;1'),('joliet_path','/W2KBOOT.BIN'),('joliet_path','/W2KBOOT.CAT')}
        if observed!=set(expected)|extra:raise ValueError('ISO namespace set changed unexpectedly')
        with partial.open('rb') as f:
            pvd=read_extent(f,16*2048,2048)
            if pvd[:7]!=b'\x01CD001\x01':raise ValueError('NT-compatible primary descriptor missing')
            for i,((namespace,path),identity) in enumerate(expected.items()):
                rec=check.get_record(**{namespace:path})
                if rec.data_length!=identity['bytes'] or extent_hash(f,rec.extent_location()*2048,rec.data_length)!=identity['sha256']:raise ValueError('ISO readback mismatch '+path)
                if i%250==0:budget(0)
            entry=check.eltorito_boot_catalog.initial_entry;boot=manifest['boot']
            if entry.boot_media_type!=0 or entry.boot_indicator!=0x88 or entry.load_segment!=boot['load_segment'] or entry.sector_count!=boot['load_sectors']:raise ValueError('NT boot parameters changed')
            if sha(read_extent(f,entry.load_rba*2048,boot['bytes']))!=boot['sha256']:raise ValueError('Boot image changed')
            rec=check.get_record(iso_path='/W2KBOOT.CAT;1');cat=read_extent(f,rec.extent_location()*2048,2048)
            if cat[30:32]!=b'\x55\xaa' or sum(struct.unpack('<16H',cat[:32]))&65535 or cat[32:34]!=b'\x88\0' or struct.unpack_from('<I',cat,40)[0]!=entry.load_rba:raise ValueError('Invalid NT boot catalog')
            if check.pvd.volume_identifier.decode('ascii').rstrip()!=manifest['volume_id']:raise ValueError('Volume label changed')
    finally:check.close()
    partial.rename(output)
    return dict(bytes=output.stat().st_size,sha256=digest(output),namespace_paths_verified=len(expected),boot_image_exact=True,boot_media='no-emulation',primary_and_joliet_aliases_preserved=True,all_payloads_verified=True,metadata=metadata)

