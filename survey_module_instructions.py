"""Catalog exact W2K image sites for later driver/user-mode iterations."""
from pathlib import Path
import json,hashlib
import build_kernel_386 as core
import pefile
R=Path(__file__).resolve().parent;results=[]
for f in (R/'expanded').glob('*'):
 if f.suffix.lower() not in ['.exe','.dll','.sys']:continue
 try:p=pefile.PE(str(f))
 except pefile.PEFormatError:continue
 items,rejected=core.collect(p)
 entry=dict(name=f.name,sha256=hashlib.sha256(f.read_bytes()).hexdigest(),image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected)
 results.append(entry)
 print(f.name,dict(core.collections.Counter(x['op'] for x in items)),len(rejected),'rejected')
(R/'reports/module-instruction-catalog.json').write_text(json.dumps(results,indent=2))
