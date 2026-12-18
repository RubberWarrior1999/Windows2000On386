"""Check new/changed binaries since the corpus inventory without touching foreign projects."""
import hashlib,json,sqlite3,struct,subprocess
from pathlib import Path
from proof_cache_v57x import R,O
import audit_foreign_gdi_imports_v57x as audit

def main():
    out=O/'foreign-GDI-refresh';out.mkdir(exist_ok=True)
    db=sqlite3.connect('file:'+str(O/'inventory-cache.sqlite').replace('\\','/')+'?mode=ro',uri=True)
    cached={p:(size,mtime) for p,size,mtime in db.execute('SELECT path,size,mtime FROM files')};db.close()
    roots=[p for p in R.parent.iterdir() if p.is_dir() and p.name.startswith(('nt4-','xp386-','xp486-','server2003-'))]
    images={};errors=[];considered=0;changed=0;unchanged=0
    for root in roots:
        args=['rg','--files','--hidden','--no-ignore','-g','!**/.git/**','-g','!**/tools/**','-g','!**/emulator*/**','-g','!**/*-src/**','-g','!**/extension/**']
        for suffix in ['.exe','.dll','.sys','.drv','.bin']:args+=['-g','*'+suffix]
        p=subprocess.run(args,cwd=root,capture_output=True,text=True,creationflags=0x08000000);assert p.returncode in [0,1],p.stderr
        for rel in p.stdout.splitlines():
            path=root/rel;considered+=1
            try:
                stat=path.stat()
                if cached.get(str(path))==(stat.st_size,stat.st_mtime_ns):unchanged+=1;continue
                changed+=1
                with path.open('rb') as f:
                    head=f.read(64)
                    if len(head)<64 or head[:2]!=b'MZ':continue
                    offset=struct.unpack_from('<I',head,60)[0]
                    if offset>stat.st_size-4:continue
                    f.seek(offset)
                    if f.read(4)!=b'PE\0\0':continue
                    f.seek(0);raw=f.read()
                if b'win32k' not in raw.lower():continue
                digest=hashlib.sha256(raw).hexdigest()
                row=images.setdefault(digest,dict(sha256=digest,path=str(path),bytes=len(raw),format='PE',projects=[],aliases=[]))
                row['aliases'].append(str(path))
                if root.name not in row['projects']:row['projects'].append(root.name)
            except OSError as error:errors.append(dict(path=str(path),error=str(error)))
        print('GDI REFRESH',root.name,'paths',considered,'new/changed',changed,'potential images',len(images),flush=True)
    (out/'inventory.json').write_text(json.dumps(dict(images=list(images.values())),indent=2));audit.O=out;audit.main()
    (out/'scan.json').write_text(json.dumps(dict(status='DIFFERENTIAL_SCAN_COMPLETE',roots=[str(r) for r in roots],paths_considered=considered,metadata_unchanged=unchanged,new_or_changed_paths=changed,potential_WIN32K_images=len(images),errors=errors,
      limitation='Unchanged size/mtime paths reuse the earlier full-content audit; each newly considered relevant PE is freshly hashed. No foreign file was changed.'),indent=2))

if __name__=='__main__':main()
