"""Bind instruction-bearing installed modules to their CD/UNIPROC variants."""
from pathlib import Path
import sys,json,hashlib,subprocess,io,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile,pycdlib
from build_kernel_386 import collect
cat=json.loads((R/'reports/iteration14-setup-dll-catalog.json').read_text())
cat=[x for x in cat if not x['name'].startswith(('ntkrnl','ntoskrnl'))]
inv=json.loads((R/'reports/iteration14-dll-inventory.json').read_text())
# The first scanner also inventories EXEs; admit them for calls made by DLLs.
for x in inv['inventory']:
 if x['name'].endswith('.exe') and not x['name'].startswith(('ntoskrnl','ntkrnl')) and (x['counts'] or x['rejected']):
  raw=(R/'expanded/v14-stage'/x['name']).read_bytes();p=pefile.PE(data=raw);items,rejected=collect(p,include_cx8=True)
  if not any(m['source_path']=='v14-stage/'+x['name'] for m in cat):cat.append(dict(name=x['name'],source_path='v14-stage/'+x['name'],sha256=x['sha256'],image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected))
wanted={x['name'] for x in cat if x['items'] or x['rejected']};known={x['sha256'] for x in cat};rows=[]
c=pycdlib.PyCdlib();c.open(str(R.parent/'Windows 2000 - 386 installer v13 experimental.iso'))
O=R/'expanded/v14-media';O.mkdir(exist_ok=True)
for directory,dirs,files in c.walk(iso_path='/I386'):
 for filename in files:
  name=filename.split(';')[0].lower();expanded=name[:-1]+('l' if name.endswith('.dl_') else 'e') if name.endswith(('.dl_','.ex_')) else name
  if expanded not in wanted:continue
  path=directory.rstrip('/')+'/'+filename;fp=io.BytesIO();c.get_file_from_iso_fp(fp,iso_path=path);raw=fp.getvalue()
  folder=O/directory.strip('/').replace('/','-');folder.mkdir(exist_ok=True)
  if raw.startswith(b'MSCF'):
   cabinet=folder/name
   if not cabinet.exists():cabinet.write_bytes(raw)
   dest=folder/expanded
   if not dest.exists():subprocess.run(['expand.exe','-r',str(cabinet),str(folder)],check=True,capture_output=True)
   raw=dest.read_bytes()
  elif raw.startswith(b'MZ'):
   dest=folder/expanded
   if not dest.exists():dest.write_bytes(raw)
  else:raise AssertionError((path,'Unrecognized payload'))
  digest=hashlib.sha256(raw).hexdigest();row=dict(iso_path=path,name=expanded,sha256=digest,already_bound=digest in known)
  if digest not in known:
   p=pefile.PE(data=raw);items,rejected=collect(p,include_cx8=True)
   cat.append(dict(name=expanded,source_path=dest.relative_to(R/'expanded').as_posix(),sha256=digest,image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected));known.add(digest)
   row.update(sites=len(items),rejected=rejected)
  rows.append(row)
c.close()
(R/'reports/iteration14-setup-dll-catalog.json').write_text(json.dumps(cat,indent=2))
(R/'reports/iteration14-media-coverage.json').write_text(json.dumps(rows,indent=2))
print(json.dumps(dict(media_records=len(rows),new_variants=sum(not x['already_bound'] for x in rows),catalog_records=len(cat),candidate_sites=sum(len(x['items']) for x in cat),rejected={x['source_path']:x['rejected'] for x in cat if x['rejected']}),indent=2))
