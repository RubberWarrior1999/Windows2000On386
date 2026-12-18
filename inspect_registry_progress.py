"""Compare registry cell candidates in saved experimental guest RAM only.

This is a progress indicator, not a complete hive parser or a key count:
RAM can contain cached copies of bins and temporary allocations.
Never expose registry value contents.
"""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
def survey(label):
 b=(R/'reports'/label/'guest-ram.bin').read_bytes();bins=[];cells=[];at=0
 for off in range(0,len(b)-4096,4096):
  if b[off:off+4]!=b'hbin':continue
  relative,size=struct.unpack_from('<II',b,off+4)
  if relative%4096==0 and 4096<=size<=0x100000 and size%4096==0:
   bins.append(dict(physical=hex(off),relative_offset=relative,bytes=size))
 while True:
  at=b.find(b'nk',at)
  if at<0:break
  p=at;at+=2
  if p<4 or p+76>=len(b) or (p-4)%8:continue
  size=struct.unpack_from('<i',b,p-4)[0];flags=struct.unpack_from('<H',b,p+2)[0]
  n,c=struct.unpack_from('<HH',b,p+72)
  if not (-65536<=size<=-80 and -size%8==0 and 0<n<=512 and 80+n<=-size and c<=512):continue
  name=b[p+76:p+76+n]
  try:decoded=name.decode('ascii' if flags&0x20 else 'utf-16le')
  except UnicodeError:continue
  if not decoded or any(ord(x)<32 for x in decoded):continue
  cells.append((p,decoded))
 return dict(capture=label,hbin_headers=len(bins),hbin_relative_max=max((x['relative_offset'] for x in bins),default=0),allocated_nk_candidates=len(cells),unique_candidate_names=len(set(x[1] for x in cells)),candidate_names=sorted(set(x[1] for x in cells)),bins=bins)
reports=[survey(x) for x in sys.argv[1:]]
(R/'reports/iteration7-registry-progress.json').write_text(json.dumps(dict(method='Saved RAM structural indicators, not a logical hive key count',captures=reports),indent=2))
for r in reports:print(json.dumps({k:v for k,v in r.items() if k not in ['candidate_names','bins']}))
