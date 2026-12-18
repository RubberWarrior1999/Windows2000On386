"""Session-specific SSD accounting and lossless verified RAM compression."""
import gzip,hashlib,shutil,os,time,argparse
from dxt_v65 import *
def roots():return [O]+list((R/'reports').glob('dxt-v64-server65-*'))+list((R/'reports').glob('dxt-v64-math65-*'))+list((R/'reports').glob('v65-dxt-*'))
def monitor():
    # On Windows DirEntry.stat reuses directory-enumeration attributes. Avoid
    # tens of thousands of redundant Path.stat calls against the proof cache.
    files=[];pending=[str(p) for p in roots() if p.exists()]
    while pending:
        folder=pending.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):pending.append(entry.path)
                elif entry.is_file(follow_symlinks=False):files.append((entry.path,entry.stat(follow_symlinks=False).st_size))
    logical=sum(size for path,size in files);free=shutil.disk_usage(R).free
    previous=read(O/'storage.json') if (O/'storage.json').exists() else {};samples=previous.get('samples',[]);samples.append(dict(epoch=time.time(),free_bytes=free,session_logical_bytes=logical))
    data=dict(initial_free_observed_bytes=80847876096,initial_note='First v65 measured free bytes; other projects also change SSD usage',free_bytes=free,session_logical_bytes=logical,peak_session_logical_bytes=max([previous.get('peak_session_logical_bytes',0),logical]+[s['session_logical_bytes'] for s in samples]),minimum_observed_free_bytes=min(s['free_bytes'] for s in samples),reserve_bytes=25_000_000_000,capture_threshold_bytes=35_000_000_000,growth_limit_bytes=5_000_000_000,samples=samples,largest=[dict(path=path,bytes=size) for path,size in sorted(files,key=lambda row:-row[1])[:20]],policy='Shared reserve25GB; below35GB no large captures/disks; at25GB low-storage math/static only. Corrected in v66 without rewriting historical storage evidence. Conservative cap uses logical bytes, not smaller NTFS allocation.')
    save('storage.json',data);print('SSD free GiB',round(free/2**30,3),'session GiB',round(logical/2**30,3),flush=True);return data
def compress():
    records=[]
    for folder in list((R/'reports').glob('dxt-v64-server65-*'))+list((R/'reports').glob('dxt-v64-math65-*')):
        # Completed experiment only. No live VM, disk image, reference or unique
        # negative output is removed; compressed RAM retains exact original bytes.
        result=folder/'result.json'
        if not result.exists() or read(result).get('benchmark_marker')!='0x64d00d64':continue
        p=folder/'guest-ram.bin'
        if not p.exists():continue
        destination=p.with_suffix('.bin.gz');tmp=destination.with_suffix('.gz.tmp');assert not destination.exists()
        h=hashlib.sha256();size=p.stat().st_size
        with p.open('rb') as src,gzip.open(tmp,'xb',compresslevel=6) as dst:
            for block in iter(lambda:src.read(1<<20),b''):h.update(block);dst.write(block)
        check=hashlib.sha256()
        with gzip.open(tmp,'rb') as src:
            for block in iter(lambda:src.read(1<<20),b''):check.update(block)
        assert check.digest()==h.digest();os.replace(tmp,destination)
        assert p.resolve().is_relative_to(folder.resolve()) and p.name=='guest-ram.bin';p.unlink()
        records.append(dict(source=str(p),archive=str(destination),original_bytes=size,compressed_bytes=destination.stat().st_size,sha256=h.hexdigest(),roundtrip_verified=True))
    previous=read(O/'compressed-ram.json') if (O/'compressed-ram.json').exists() else {'records':[]};previous['records'].extend(records);save('compressed-ram.json',previous);monitor()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['monitor','compress']);a=p.parse_args();compress() if a.action=='compress' else monitor()
