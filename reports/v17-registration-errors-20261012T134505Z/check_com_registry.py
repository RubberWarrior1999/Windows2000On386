"""Read only selected COM keys from the live FAT16 SOFTWARE hive; no mounting."""
from pathlib import Path
import sys,struct,json,hashlib
O=Path(__file__).resolve().parent;R=O.parents[1]
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
try:b=f.content('/WINNT.1/SYSTEM32/CONFIG/SOFTWARE')
finally:f.close()
def u(a):return struct.unpack_from('<I',b,a)[0]
def h(a):return struct.unpack_from('<H',b,a)[0]
def cell(r):
 a=4096+r;assert a+4<len(b);s=struct.unpack_from('<i',b,a)[0];assert s<0 and a-s<=len(b);return a+4
def name(r):
 a=cell(r);assert b[a:a+2]==b'nk';n=h(a+72);return b[a+76:a+76+n].decode('cp1252' if h(a+2)&32 else 'utf-16le')
def index(r,depth=0):
 assert depth<8;a=cell(r);sig=b[a:a+2];n=h(a+2);assert n<50000
 if sig in (b'lf',b'lh'):return [u(a+4+8*j) for j in range(n)]
 if sig==b'li':return [u(a+4+4*j) for j in range(n)]
 if sig==b'ri':return [x for j in range(n) for x in index(u(a+4+4*j),depth+1)]
 raise ValueError('Unsupported index '+str(sig))
def lookup(path):
 r=u(0x24)
 for part in path.split('\\'):
  a=cell(r);n=u(a+20)
  if not n:return None
  r=next((x for x in index(u(a+28)) if name(x).lower()==part.lower()),None)
  if r is None:return None
 return r
def values(r):
 a=cell(r);n=u(a+36);out={}
 if not n:return out
 p=cell(u(a+40))
 for j in range(n):
  q=cell(u(p+j*4));assert b[q:q+2]==b'vk';ln=h(q+2);size=u(q+4);typ=u(q+12)
  k=b[q+20:q+20+ln].decode('cp1252' if h(q+16)&1 else 'utf-16le')
  raw=b[q+8:q+12][:size&0x7fffffff] if size&0x80000000 else b[cell(u(q+8)):cell(u(q+8))+size]
  if typ in (1,2):out[k]=raw.decode('utf-16le',errors='replace').rstrip('\0')
 return out
paths=[r'Classes\CLSID\{1EF94880-01A8-11d2-A90B-00AA00BF3363}',r'Classes\CLSID\{1EF94880-01A8-11d2-A90B-00AA00BF3363}\InprocServer32',r'Classes\CLSID\{e436ebb3-524f-11ce-9f53-0020af0ba770}\InprocServer32',r'Classes\CLSID\{e436ebb2-524f-11ce-9f53-0020af0ba770}\InprocServer32']
rows=[]
for path in paths:
 r=lookup(path);rows.append({'path':path,'exists':r is not None,'values':values(r) if r is not None else None})
report={'read_only':True,'live_nonatomic':True,'hive_sha256':hashlib.sha256(b).hexdigest(),'hive_sequence':[u(4),u(8)],'keys':rows,'limit':'Disk hive can lag live registry and may be mid-write.'}
(O/'selected-com-registry.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report,indent=2))
