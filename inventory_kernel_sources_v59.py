"""Read-only recovery-source inventory; extracts only into a new research folder."""
import hashlib,io,json,subprocess,sys,struct
from perf_storage_v59 import R,OUT,sha,locked_read
from recover_windows_v57x import FAT16
sys.path.insert(0,str(R/'reports/performance-v57/extension/infrastructure/hive-deps'))
from Registry import Registry

def main():
    dest=OUT/'persistence/source-inventory';dest.mkdir(parents=True,exist_ok=True);assert not (dest/'inventory.json').exists()
    report={'disks':{},'native_expander':'C:/Windows/System32/expand.exe','ISO_attached_to_guest':False}
    for label,disk in [('protected',R/'reports/performance-v58/protected-am386-explorer/disk.img'),('final',OUT/'windows/am386-combined-resume/vm/disk.img')]:
        folder=dest/label;folder.mkdir(exist_ok=True);rows=[];hives={}
        with locked_read(disk):
            fs=FAT16(disk)
            try:
                for path in fs.files:
                    name=path.rsplit('/',1)[-1]
                    if name.startswith(('NTOSKR','NTKRNL')) or name in ['SFC.DLL','SFCFILES.DLL']:
                        raw=fs.content(path);rows.append(dict(path=path,size=len(raw),SHA256=hashlib.sha256(raw).hexdigest(),kind='loose_file'))
                    if name.endswith('.CAB'):
                        raw=fs.content(path);ident=hashlib.sha256(raw).hexdigest();cab=folder/(ident+'.cab')
                        if not cab.exists():cab.write_bytes(raw)
                        listing=subprocess.run([report['native_expander'],'-D',str(cab)],capture_output=True,creationflags=0x08000000)
                        (folder/(ident+'-listing.txt')).write_bytes(listing.stdout+listing.stderr)
                        entries=[]
                        for pattern in ['ntoskrnl.exe','ntkrnlmp.exe','ntkrnlpa.exe','ntkrpamp.exe']:
                            if pattern.encode() not in listing.stdout.lower():continue
                            target=folder/(ident+'-contents');target.mkdir(exist_ok=True)
                            p=subprocess.run([report['native_expander'],'-F:'+pattern,str(cab),str(target)],capture_output=True,creationflags=0x08000000)
                            entries.append(dict(name=pattern,returncode=p.returncode,files=[dict(name=x.name,size=x.stat().st_size,SHA256=sha(x)) for x in target.glob(pattern)]))
                        rows.append(dict(path=path,size=len(raw),SHA256=ident,kind='cabinet',listing_returncode=listing.returncode,kernels=entries))
                for name in ['SYSTEM','SOFTWARE']:
                    raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/'+name);hive=Registry.Registry(io.BytesIO(raw));found=[]
                    def walk_inner(key):
                        for v in key.values():
                            n=v.name().lower()
                            if any(x in n for x in ['sfc','sourcepath','installation sources','servicepacksource','dllcache']):
                                value=v.value();found.append(dict(key=key.path(),name=v.name(),value=value.hex() if isinstance(value,bytes) else value))
                        try:subs=key.subkeys()
                        except (struct.error,Registry.RegistryParse.ParseException) as e:
                            found.append(dict(key=key.path(),unreadable_subkeys=str(e)));return
                        for sub in subs:walk(sub)
                    def walk(key):
                        try:walk_inner(key)
                        except (struct.error,Registry.RegistryParse.ParseException) as e:found.append(dict(key=key.path(),unreadable_values=str(e)))
                    walk(hive.root());hives[name]=dict(SHA256=hashlib.sha256(raw).hexdigest(),settings=found)
                report['disks'][label]=dict(path=str(disk),files=rows,hives=hives,total_files=len(fs.files),ntoskrnl_cache_present='/WINNT.1/SYSTEM32/DLLCACHE/NTOSKRNL.EXE' in fs.files)
            finally:fs.close()
    report['scope']='All allocated FAT16 filenames and all CAB listings on the two named disks. Registry paths recorded; unattached ISO and unavailable media are separate obligations. Equal payload hashes identify candidate sources, not the writer.'
    (dest/'inventory.json').write_text(json.dumps(report,indent=2));print(json.dumps({k:dict(files=len(v['files']),ntoskrnl_cache_present=v['ntoskrnl_cache_present']) for k,v in report['disks'].items()},indent=2))

if __name__=='__main__':main()
