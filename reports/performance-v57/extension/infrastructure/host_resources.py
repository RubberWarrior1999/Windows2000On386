"""Cross-run leases and Windows process/CPU samples. No visible windows."""
import ctypes,os,time,json,sqlite3,uuid
from pathlib import Path
from shared.search_profiles import memory

def process(pid):
    if os.name!='nt':return dict(alive=pid==os.getpid(),rss=0,cpu=0,created=0)
    k=ctypes.windll.kernel32;k.OpenProcess.restype=ctypes.c_void_p
    handle=k.OpenProcess(0x410,False,pid)
    if not handle:
        # Access denied is not evidence that a cooperating elevated worker died.
        denied=k.GetLastError()==5
        return dict(alive=denied,rss=0,cpu=0,created=0,inaccessible=denied)
    try:
        times=[ctypes.c_ulonglong() for _ in range(4)]
        k.GetProcessTimes(ctypes.c_void_p(handle),*[ctypes.byref(v) for v in times]);code=ctypes.c_ulong()
        k.GetExitCodeProcess(ctypes.c_void_p(handle),ctypes.byref(code))
        class PMC(ctypes.Structure):
            _fields_=[('cb',ctypes.c_ulong),('faults',ctypes.c_ulong)]+[(n,ctypes.c_size_t) for n in ['peak','rss','paged_peak','paged','nonpaged_peak','nonpaged','pagefile','pagefile_peak']]
        p=PMC();p.cb=ctypes.sizeof(p);ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(handle),ctypes.byref(p),p.cb)
        return dict(alive=code.value==259,rss=p.rss,cpu=(times[2].value+times[3].value)/1e7,created=times[0].value)
    finally:k.CloseHandle(ctypes.c_void_p(handle))

class Meter:
    def __init__(self):self.last=None
    def sample(self,pids):
        now=time.monotonic();ps={pid:process(pid) for pid in set(pids)};cpu=sum(p['cpu'] for p in ps.values())
        idle=ctypes.c_ulonglong();kernel=ctypes.c_ulonglong();user=ctypes.c_ulonglong()
        ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle),ctypes.byref(kernel),ctypes.byref(user))
        current=(now,idle.value,kernel.value+user.value,ps);busy=own=0
        if self.last:
            dt=now-self.last[0];total=current[2]-self.last[2]
            busy=1-(current[1]-self.last[1])/max(1,total)
            own=sum(max(0,p['cpu']-self.last[3].get(pid,{}).get('cpu',p['cpu'])) for pid,p in ps.items())/max(.001,dt)/(os.cpu_count() or 1)
        self.last=current
        return dict(time=time.time(),rss=sum(p['rss'] for p in ps.values()),available=memory()['available'],system_busy=busy,pipeline_cpu=min(1,own),external_busy=max(0,busy-own),processes=len(ps))

class Host:
    def __init__(self,path,cap=8,ram_mb=4096):
        self.path=str(path);Path(path).parent.mkdir(parents=True,exist_ok=True)
        self.cap=min(cap,os.cpu_count() or 1);self.ram=ram_mb*2**20
        db=self.connect();db.executescript('CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY,owner INTEGER,worker INTEGER,extras TEXT,tokens INTEGER,ram INTEGER,created REAL); CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY,pid INTEGER,cap INTEGER,ram INTEGER);');db.close()
        self.client=uuid.uuid4().hex
        db=self.connect();db.execute('INSERT INTO clients VALUES(?,?,?,?)',(self.client,os.getpid(),self.cap,self.ram));db.commit();db.close()
    def connect(self):return sqlite3.connect(self.path,timeout=30)
    def acquire(self,tokens=1,ram_mb=256):
        db=self.connect();db.execute('BEGIN IMMEDIATE')
        for key,owner,worker,extras in db.execute('SELECT id,owner,worker,extras FROM leases').fetchall():
            if not any(process(pid)['alive'] for pid in [owner,worker]+json.loads(extras) if pid):db.execute('DELETE FROM leases WHERE id=?',(key,))
        for ident,pid in db.execute('SELECT id,pid FROM clients').fetchall():
            if not process(pid)['alive']:db.execute('DELETE FROM clients WHERE id=?',(ident,))
        caps=db.execute('SELECT min(cap),min(ram) FROM clients').fetchone();used=db.execute('SELECT coalesce(sum(tokens),0),coalesce(sum(ram),0) FROM leases').fetchone()
        if used[0]+tokens>min(self.cap,caps[0] or self.cap) or used[1]+ram_mb*2**20>min(self.ram,caps[1] or self.ram) or memory()['available']<ram_mb*2**20*2:db.rollback();db.close();return None
        key=uuid.uuid4().hex;db.execute('INSERT INTO leases VALUES(?,?,?,?,?,?,?)',(key,os.getpid(),0,'[]',tokens,ram_mb*2**20,time.time()));db.commit();db.close();return key
    def release(self,key):
        db=self.connect();db.execute('DELETE FROM leases WHERE id=?',(key,));db.commit();db.close()
    def pids(self):
        db=self.connect();rows=db.execute('SELECT owner,worker,extras FROM leases WHERE owner=?',(os.getpid(),)).fetchall();db.close()
        return {pid for a,b,c in rows for pid in [a,b]+json.loads(c) if pid}
    def close(self):
        db=self.connect();db.execute('DELETE FROM clients WHERE id=?',(self.client,));db.commit();db.close()

def bind(path,lease,extra=None):
    db=sqlite3.connect(path,timeout=30)
    if extra:
        row=db.execute('SELECT extras FROM leases WHERE id=?',(lease,)).fetchone()
        if row:db.execute('UPDATE leases SET extras=? WHERE id=?',(json.dumps(sorted(set(json.loads(row[0])+[extra]))),lease))
    else:db.execute('UPDATE leases SET worker=? WHERE id=?',(os.getpid(),lease))
    db.commit();db.close()
