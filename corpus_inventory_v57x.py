"""Inventory available local PE/NE/LE/W3/W4 images by content, never by offset import."""
import collections,hashlib,json,os,struct,subprocess,re,sqlite3,concurrent.futures
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';O.mkdir(exist_ok=True)
ROOTS=['win2000-386-plan','nt4-386-audit','xp386-port','xp486-cpuid','xp486-cpuid-v4','server2003-sp2-audit',
 'server2003-386-port','server2003-partial-superopt-v26','server2003-heterogeneous-v27','server2003-superopt-v22',
 'server2003-hybrid-superopt-v25','win98fe-386-audit','win98se-386-audit','winme-386-audit','win98-fe-media-compare']
ROOTS=sorted(set(ROOTS)|{p.name for p in R.parent.iterdir() if p.is_dir() and p.name.startswith(('server2003-','xp386-','xp486-','nt4-','win2000-','win98','winme-'))})
SUFFIXES=['.exe','.dll','.sys','.drv','.vxd','.386','.cpl','.ocx','.acm','.scr','.bin']
def main():
    rows={};exceptions=[];seen=0;formats=collections.Counter();paths=0
    cache=sqlite3.connect(O/'inventory-cache.sqlite');cache.execute('CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY,size INTEGER,mtime INTEGER,result TEXT)')
    cached={path:(size,mtime,json.loads(result)) for path,size,mtime,result in cache.execute('SELECT * FROM files')}
    def probe(path):
        try:
            stat=path.stat();prior=cached.get(str(path))
            if prior and prior[:2]==(stat.st_size,stat.st_mtime_ns):return path,prior[2],stat,None
            with path.open('rb') as f:
                head=f.read(64)
                if head[:2]!=b'MZ' or len(head)<64:return path,None,stat,None
                offset=struct.unpack_from('<I',head,60)[0]
                if offset>stat.st_size-2:return path,None,stat,None
                f.seek(offset);signature=f.read(4);fmt=signature[:2].decode('ascii',errors='replace')
                if fmt not in ['PE','NE','LE','LX','W3','W4']:return path,None,stat,None
                declared=bool(re.fullmatch('[a-f0-9]{64}',path.stem) and path.suffix=='.bin')
                if declared:sha=path.stem
                else:f.seek(0);sha=hashlib.file_digest(f,'sha256').hexdigest()
            return path,dict(sha256=sha,format=fmt,hash_requires_fresh_worker_verification=True,content_addressed_filename=declared),stat,None
        except (OSError,ValueError) as error:return path,None,None,str(error)
    for rootname in ROOTS:
        root=R.parent/rootname
        if not root.exists():continue
        args=['rg','--files','--hidden','--no-ignore','-g','!**/.git/**','-g','!**/tools/**','-g','!**/emulator*/**','-g','!**/*-src/**','-g','!**/extension/**']
        for suffix in SUFFIXES:args+=['-g','*'+suffix]
        proc=subprocess.run(args,cwd=root,capture_output=True,text=True,check=False,creationflags=0x08000000)
        available=[root/name for name in proc.stdout.splitlines()]
        print('INVENTORY ROOT',rootname,len(available),'paths',flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
          for path,item,stat,error in pool.map(probe,available):
            paths+=1
            if stat:cache.execute('INSERT OR REPLACE INTO files VALUES(?,?,?,?)',(str(path),stat.st_size,stat.st_mtime_ns,json.dumps(item)))
            if paths%500==0:cache.commit();print('INVENTORY PROGRESS',rootname,paths,len(rows),flush=True)
            if error:exceptions.append(dict(path=str(path),error=error))
            if item:
                sha,fmt=item['sha256'],item['format']
                formats[fmt]+=1
                if sha not in rows:rows[sha]=dict(sha256=sha,path=str(path),bytes=stat.st_size,format=fmt,projects=[],aliases=[],priority=0,hash_requires_fresh_worker_verification=True)
                row=rows[sha];row['aliases'].append(str(path))
                if rootname not in row['projects']:row['projects'].append(rootname)
                module=path.name.lower();score=100 if module in ['ntoskrnl.exe','ntkrnlmp.exe','win32k.sys','kernel32.dll','gdi32.dll','ntdll.dll','msvcrt.dll','vga.dll','vga.drv','dibeng.dll'] else 0
                if 'installer-v57-performance-lab' in str(path):score+=20
                row['priority']=max(row['priority'],score)
        cache.commit()
        print('INVENTORY',rootname,'unique',len(rows),'paths',paths,flush=True)
    # Old corpus records that are genuinely missing stay explicit exclusions.
    old=json.loads((R/'reports/constant-fold-v56/corpus.json').read_text())
    for item in old['modules']:
        if item['sha256'] not in rows:exceptions.append(dict(project='Windows2000-v56',module=item['module'],sha256=item['sha256'],reason='NOT_FOUND_IN_AVAILABLE_INVENTORY',path=item.get('source')))
    result=dict(status='AVAILABLE_CORPUS_INVENTORIED',roots=ROOTS,paths_considered=paths,format_alias_counts=dict(formats),unique_images=len(rows),
        images=sorted(rows.values(),key=lambda r:(-r['priority'],r['sha256'])),source_exclusions=exceptions,
        compressed_formats_need_loader_adapter=True,all_available_aliases_preserved=True,ISO_modified=False)
    (O/'inventory.json').write_text(json.dumps(result,indent=2),encoding='utf-8');cache.close();print('CORPUS INVENTORY COMPLETE',len(rows),'unique;',len(exceptions),'exclusions',flush=True)
if __name__=='__main__':main()
