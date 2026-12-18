"""Isolated Server2003/DXTMSFT v66 scope; no old queue or VM admission."""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,os,tempfile

R=Path(__file__).resolve().parent
ROOT=R/'reports/atomic-contracts-v61/DXTMSFT'
PREV=ROOT/'research-v65'
OUT=ROOT/'research-v66'
SHARED=R.parent/'superopt-shared-ssa-v61'
RAW62=R/'reports/performance-v59/windows/v62-native-resume/vm/disk.img'
PRIVATE=PREV/'Windows/vm/disk.img'


def utc():return datetime.now(timezone.utc).isoformat()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(p):
 with Path(p).open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()


def save(name,value):
 p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
 fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.v66-')
 try:
  with os.fdopen(fd,'w',encoding='utf-8')as f:json.dump(value,f,indent=2,ensure_ascii=False);f.write('\n');f.flush();os.fsync(f.fileno())
  os.replace(tmp,p)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
 return p


def init():
 OUT.mkdir(exist_ok=True)
 request=Path(r'C:\Users\user\.codex\attachments\e1640507-b6c4-457e-ba03-74de99f42333\Texto pegado.txt')
 if not(OUT/'request.txt').exists():(OUT/'request.txt').write_bytes(request.read_bytes())
 path=OUT/'decisions.json'
 if not path.exists():save('decisions.json',dict(utc=utc(),state='ACTIVE',decisions=[
  dict(id='boot-stage',question='Which boot stage actually executes and where does the private DXT copy diverge from RAW v62?',state='IN_PROGRESS',reason_to_run='Qualify loader/platform ownership before changing any Windows component',no_new_disk=True),
  dict(id='seven-server',question='Admit, reject or specifically block each of the seven source-reachable Server windows',state='PENDING',no_catalog_expansion=True),
  dict(id='COM-existing',question='Does the existing COM workload finish with functional COMPLETE and exact loaded image identity?',state='BLOCKED_ON_QUALIFIED_BOOT'),
  dict(id='486-arithmetic',question='Can an existing measured arithmetic family be admitted at a reachable Server site with actual 486 benefit?',state='PENDING')],
  certified_bytes=0,assigned_bytes=0,reused_bytes=0,integrated_changes=0,
  protected_RAW62_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',
  other_Windows2000_v66_campaign_not_owned=True,no_active_ISO_mutation=True))


if __name__=='__main__':init()
