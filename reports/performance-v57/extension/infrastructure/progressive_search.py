"""Resumable inverse affine search. Deferred beam/path states remain on disk.

SQLite stores the expansion cursor of every node, including partial expansions.
Higher profiles reopen earlier deferred nodes: no rerun from an empty beam.
The grammar is bounded and these budgets are not completeness claims.
"""
import sqlite3,json,hashlib,time
from pathlib import Path
from search_profiles import memory

class Search:
    def __init__(self,path,coefficient,source,dest,hybrid):
        self.h=hybrid;self.source=source;self.dest=dest;self.k=hybrid.signed(coefficient)
        self.ops=[(-1,0,f'neg {dest}','neg')]+[(1<<n,0,f'shl {dest},{n}','shift') for n in [1,2,3,4,8]]
        if dest!='esp':self.ops += [(n,0,f'lea {dest},[{dest}+{dest}*{n-1}]','mul-lea') for n in [3,5,9]]
        if source!=dest:
            self.ops += [(1,1,f'add {dest},{source}','add'),(1,-1,f'sub {dest},{source}','sub')]
            if dest!='esp':self.ops += [(n,1,f'lea {dest},[{source}+{dest}*{n}]','affine') for n in [2,4,8]]
            if source!='esp':self.ops += [(1,n,f'lea {dest},[{dest}+{source}*{n}]','affine') for n in [2,4,8]]
        contract=json.dumps([self.k,source,dest,self.ops,Path(hybrid.__file__).read_text(),Path(__file__).read_text()],sort_keys=True)
        self.key=hashlib.sha256(contract.encode()).hexdigest();path=Path(path);path.mkdir(parents=True,exist_ok=True)
        self.db=sqlite3.connect(path/(self.key+'.sqlite'),timeout=60)
        self.db.executescript('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v INTEGER); CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY,depth INTEGER,value INTEGER,path TEXT,rank INTEGER,cursor INTEGER DEFAULT 0,encoded INTEGER DEFAULT 0,UNIQUE(depth,value,path)); CREATE INDEX IF NOT EXISTS depth_rank ON nodes(depth,rank,value); CREATE TABLE IF NOT EXISTS found(raw TEXT PRIMARY KEY,meta TEXT);')
        self.db.execute('INSERT OR IGNORE INTO nodes(depth,value,path,rank) VALUES(?,?,?,?)',(0,self.k,'[]',self.rank(self.k)))
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('states',0)");self.db.commit()

    @staticmethod
    def rank(v):return (0 if v==1 else 1 if -128<=v<=127 else 2)*2**33+abs(v)

    def encode(self,node):
        ident,depth,value,path,cursor,encoded=node
        if encoded:return
        path=json.loads(path);a,b=1,0
        for pa,pb,_,_ in path:a=(pa*a)&0xffffffff;b=(pa*b+pb)&0xffffffff
        assert (a*value+b)&0xffffffff==self.k&0xffffffff
        family='native' if not path and value not in [0,1] else 'hybrid' if value not in [0,1] else 'arithmetic'
        for raw in self.h._encode(value,self.source,self.dest,path):
            meta=dict(seed=value,post_steps=depth,signed_imm8=-128<=value<=127,family=family,decomposition=dict(a=value,b=a,c=b,target=self.k&0xffffffff,modulus=2**32))
            self.db.execute('INSERT OR IGNORE INTO found VALUES(?,?)',(raw.hex(),json.dumps(meta)))
        self.db.execute('UPDATE nodes SET encoded=1 WHERE id=?',(ident,))

    def advance(self,profile,deadline,memory_limit_mb):
        began=time.monotonic();states=self.db.execute("SELECT v FROM meta WHERE k='states'").fetchone()[0];initial=states
        before=self.db.execute('SELECT count(*) FROM found').fetchone()[0];reason='profile_exhausted';peak=memory()['rss'];resumed=self.db.execute('SELECT count(*) FROM nodes WHERE cursor>0').fetchone()[0]
        try:
            for depth in range(profile.depth+1):
                nodes=self.db.execute('SELECT id,depth,value,path,cursor,encoded FROM (SELECT *,row_number() OVER(PARTITION BY value ORDER BY length(path),path) n FROM nodes WHERE depth=?) WHERE n<=? ORDER BY rank,length(path),path LIMIT ?', (depth,profile.paths_per_value,profile.beam)).fetchall()
                for node in nodes:
                    rss=memory()['rss'];peak=max(peak,rss)
                    if time.monotonic()>=deadline:reason='wall_time';return self.metrics(initial,states,before,began,reason,peak,resumed)
                    if rss>memory_limit_mb*2**20:reason='ram_limit';return self.metrics(initial,states,before,began,reason,peak,resumed)
                    self.encode(node)
                    if depth>=profile.depth:continue
                    ident,_,value,path,cursor,_=node;path=json.loads(path)
                    children=[(p,[list(op)]+path) for op in self.ops for p in self.h.inverse_coefficients(value,op[0],op[1])]
                    for index in range(cursor,len(children)):
                        if states>=profile.states:reason='state_limit';return self.metrics(initial,states,before,began,reason,peak,resumed)
                        prior,new=children[index];states+=1
                        self.db.execute('INSERT OR IGNORE INTO nodes(depth,value,path,rank) VALUES(?,?,?,?)',(depth+1,prior,json.dumps(new,separators=(',',':')),self.rank(prior)))
                        self.db.execute('UPDATE nodes SET cursor=? WHERE id=?',(index+1,ident))
                    if states//1024!=(states-len(children)+cursor)//1024:
                        # Cursor, proposals, nodes and total belong to one commit.
                        # A killed worker may lose only the uncommitted batch.
                        self.db.execute("UPDATE meta SET v=? WHERE k='states'",(states,));self.db.commit()
            return self.metrics(initial,states,before,began,reason,peak,resumed)
        finally:
            self.db.execute("UPDATE meta SET v=? WHERE k='states'",(states,));self.db.commit()

    def metrics(self,initial,states,before,began,reason,peak,resumed):
        return dict(states=states,new_states=states-initial,states_already_expanded=resumed,
                    proposals=self.db.execute('SELECT count(*) FROM found').fetchone()[0],new_proposals=self.db.execute('SELECT count(*) FROM found').fetchone()[0]-before,
                    deferred_nodes=self.db.execute('SELECT count(*) FROM nodes').fetchone()[0],seconds=time.monotonic()-began,peak_rss=peak,stop=reason,checkpoint=self.key)

    def proposals(self):
        return [dict(raw=bytes.fromhex(raw),**json.loads(meta)) for raw,meta in self.db.execute('SELECT raw,meta FROM found ORDER BY length(raw),raw')]

    def close(self):self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');self.db.close()
