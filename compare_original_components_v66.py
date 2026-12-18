"""Read-only executable/configuration comparison against the protected working checkpoint."""
import hashlib,json,sys
from cleanup_media_perf_v62 import KEEP
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16
from storage_budget_v66 import OUT
from perf_storage_v59 import sha

def main(final=False):
 rows={}
 for label,path in [('protected',KEEP),('repaired-private',SLOT/'disk.img')]:
  fs=FAT16(path)
  try:rows[label]={p:hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files if p.startswith('/WINNT.1/') and p.endswith(('.EXE','.DLL','.SYS'))}
  finally:fs.close()
 a,b=rows['protected'],rows['repaired-private'];common=set(a)&set(b);changed=[dict(path=p,before=a[p],after=b[p]) for p in sorted(common) if a[p]!=b[p]]
 result=dict(protected_source=str(KEEP),private_source=str(SLOT/'disk.img'),compared_common_executables=len(common),changed=changed,only_protected=sorted(set(a)-set(b)),only_private=sorted(set(b)-set(a)),key_components={p:dict(protected=a.get(p),private=b.get(p)) for p in ['/WINNT.1/SYSTEM32/BOOTVID.DLL','/WINNT.1/SYSTEM32/NTDLL.DLL','/WINNT.1/SYSTEM32/SMSS.EXE','/WINNT.1/SYSTEM32/AUTOCHK.EXE']},source_modified=False)
 nv=[]
 for name in ['asus386.nvr']:
  x=(KEEP.parent/'nvr'/name).read_bytes();y=(SLOT/'nvr'/name).read_bytes();nv.append(dict(name=name,protected_SHA256=hashlib.sha256(x).hexdigest(),current_SHA256=hashlib.sha256(y).hexdigest(),differences=[dict(offset=i,protected=u,current=v) for i,(u,v) in enumerate(zip(x,y)) if u!=v]))
 result['NVR']=nv;(OUT/('original-boot/component-comparison-final.json' if final else 'original-boot/component-comparison.json')).write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if __name__=='__main__':main('--final' in sys.argv)
