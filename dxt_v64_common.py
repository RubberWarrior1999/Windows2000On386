"""Version-isolated DXT v64 research paths and reproducible artifacts."""
import hashlib,json,os,sys,tempfile
from pathlib import Path
from active_helpers_v58 import dependency
R=Path(__file__).resolve().parent
OUT=R/'reports/atomic-contracts-v61/DXTMSFT/research-v64'
SHARED=R.parent/'superopt-shared-ssa-v61'
sys.path.insert(0,str(SHARED))
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def put(name,value):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.v64-')
    try:
        with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as f:json.dump(value,f,indent=2);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return p
