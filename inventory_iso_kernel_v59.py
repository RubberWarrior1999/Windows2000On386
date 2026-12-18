"""Inventory recovery copies on active ISO, with no mount or media changes."""
import hashlib,io,json,subprocess,sys
from perf_storage_v59 import R,OUT,sha,locked_read
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib

def main():
    source=R.parent/'Windows 2000 - 386 installer v43 experimental.iso';dest=OUT/'persistence/iso-inventory';dest.mkdir(parents=True,exist_ok=False)
    rows=[]
    with locked_read(source):
        identity=sha(source);assert identity=='b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'
        cd=pycdlib.PyCdlib();cd.open(str(source))
        try:
            for parent,dirs,files in cd.walk(iso_path='/'):
                for name in files:
                    clean=name.split(';')[0];path=parent.rstrip('/')+'/'+name
                    if not clean.upper().startswith(('NTOSKR','NTKRNL')) and not clean.upper().endswith('.CAB'):continue
                    fp=io.BytesIO();cd.get_file_from_iso_fp(fp,iso_path=path);raw=fp.getvalue();ident=hashlib.sha256(raw).hexdigest();cab=dest/(ident+'-'+clean);cab.write_bytes(raw);target=dest/ident;target.mkdir(exist_ok=True);entry=dict(iso_path=path,SHA256=ident,size=len(raw),extracted=[])
                    if clean.upper().endswith('.CAB'):
                        p=subprocess.run(['C:/Windows/System32/expand.exe','-D',str(cab)],capture_output=True,creationflags=0x08000000);(dest/(ident+'-listing.txt')).write_bytes(p.stdout+p.stderr);entry['listing_returncode']=p.returncode
                        patterns=[x for x in ['ntoskrnl.exe','ntkrnlmp.exe','ntkrnlpa.exe','ntkrpamp.exe'] if x.encode() in p.stdout.lower()]
                    elif clean.endswith('_'):patterns=[None]
                    else:patterns=[];entry['uncompressed_SHA256']=ident
                    for pattern in patterns:
                        args=['C:/Windows/System32/expand.exe']+(['-F:'+pattern] if pattern else ['-R'])+[str(cab),str(target)]
                        p=subprocess.run(args,capture_output=True,creationflags=0x08000000);entry['extracted'].append(dict(pattern=pattern,returncode=p.returncode,files=[dict(name=x.name,SHA256=sha(x),size=x.stat().st_size) for x in target.iterdir() if x.is_file()]))
                    rows.append(entry)
        finally:cd.close()
        assert sha(source)==identity
    (dest/'inventory.json').write_text(json.dumps(dict(ISO=str(source),SHA256=identity,rows=rows,read_only=True,guest_attached=False,scope='All named kernel files and all CAB directories in the ISO9660 tree; unattached during the observed replacement, therefore a regeneration source rather than evidence of the runtime writer.'),indent=2));print('ISO sources',len(rows),'unchanged',identity)

if __name__=='__main__':main()
