"""Immutable SHA-256 objects, atomic publication, OS-released writer locks."""
from pathlib import Path
from contextlib import contextmanager
import hashlib,os,time,uuid

@contextmanager
def lock(path,timeout=300):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    f=path.open('a+b');f.seek(0,2)
    if not f.tell():f.write(b'0');f.flush()
    deadline=time.monotonic()+timeout
    try:
        while True:
            try:
                f.seek(0)
                if os.name=='nt':
                    import msvcrt;msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl;fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic()>=deadline:raise TimeoutError('Concurrent writer lock: '+str(path))
                time.sleep(.02)
        try:yield
        finally:
            f.seek(0)
            if os.name=='nt':
                import msvcrt;msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl;fcntl.flock(f.fileno(),fcntl.LOCK_UN)
    finally:f.close()

class Store:
    def __init__(self,root):self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
    def publish(self,payload):
        digest=hashlib.sha256(payload).hexdigest();path=self.root/'objects'/digest[:2]/digest
        with lock(self.root/'locks'/digest):
            if path.exists():
                assert hashlib.sha256(path.read_bytes()).hexdigest()==digest,'corrupt immutable object'
            else:
                path.parent.mkdir(parents=True,exist_ok=True);tmp=path.with_name(digest+'.'+uuid.uuid4().hex+'.tmp')
                try:
                    with tmp.open('xb') as f:f.write(payload);f.flush();os.fsync(f.fileno())
                    os.replace(tmp,path)
                finally:tmp.unlink(missing_ok=True)
        return dict(path=str(path),sha256=digest)
    @staticmethod
    def validate(files):
        return bool(files) and all(Path(f['path']).is_file() and hashlib.sha256(Path(f['path']).read_bytes()).hexdigest()==f['sha256'] for f in files)
