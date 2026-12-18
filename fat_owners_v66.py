"""Include directory allocation, not just files, in crosslink evidence."""
import struct,hashlib,gzip,io
from v66_common import *
from prepare_movzx_windows_v47 import FAT16

class Overlay:
    def __init__(self,delta):
        self.base=MASTER.open('rb');self.blocks={};self.at=0
        with gzip.open(delta,'rb') as f:
            assert f.read(8)==b'V66D1\0\0\0';self.size,self.block=struct.unpack('<QI',f.read(12))
            while header:=f.read(12):
                at,n=struct.unpack('<QI',header);self.blocks[at]=f.read(n);assert len(self.blocks[at])==n
    def seek(self,at,whence=0):
        self.at=at if whence==0 else self.at+at if whence==1 else self.size+at
    def read(self,n):
        self.base.seek(self.at);raw=bytearray(self.base.read(n));end=self.at+len(raw)
        for block in range(self.at//self.block*self.block,end,self.block):
            if block not in self.blocks:continue
            lo=max(self.at,block);hi=min(end,block+self.block);raw[lo-self.at:hi-self.at]=self.blocks[block][lo-block:hi-block]
        self.at=end;return bytes(raw)
    def close(self):self.base.close()

class AuditFAT(FAT16):
    def __init__(self,path=None,delta=None):
        self.directories=[]
        if delta is None:super().__init__(path);return
        self.path=Path(delta);self.f=Overlay(delta);m=self.read(0,512);self.base=struct.unpack_from('<I',m,454)[0]*512;b=self.read(self.base,512)
        self.bps=struct.unpack_from('<H',b,11)[0];self.spc=b[13];self.res=struct.unpack_from('<H',b,14)[0];self.nf=b[16];self.entries=struct.unpack_from('<H',b,17)[0];self.spf=struct.unpack_from('<H',b,22)[0]
        self.fat=self.read(self.base+self.res*self.bps,self.spf*self.bps);self.rootat=self.base+(self.res+self.nf*self.spf)*self.bps;self.dataat=self.rootat+((self.entries*32+self.bps-1)//self.bps)*self.bps;self.files={};self.walk(self.read(self.rootat,self.entries*32),self.rootat)
    def walk(self,data,diskat=None,path='',depth=0,dirclusters=None):
        for off in range(0,len(data),32):
            e=data[off:off+32]
            if e[0]==0:break
            if e[0] in (0xe5,) or e[11]==15 or e[11]&8 or not e[11]&16:continue
            name=e[:8].decode('ascii',errors='replace').rstrip();ext=e[8:11].decode('ascii',errors='replace').rstrip()
            if name in ('.','..'):continue
            full=path+'/'+name+('.'+ext if ext else '');cluster=struct.unpack_from('<H',e,26)[0]
            self.directories.append(dict(path=full,cluster=cluster,chain=self.clusters(cluster)))
        return super().walk(data,diskat,path,depth,dirclusters)

def audit(fs):
    owners={};overlaps=[]
    for name,e in fs.files.items():
        for cluster in fs.clusters(e['cluster']):owners.setdefault(cluster,[]).append('FILE:'+name)
    for d in fs.directories:
        for cluster in d['chain']:owners.setdefault(cluster,[]).append('DIRECTORY:'+d['path'])
    overlaps=[dict(cluster=c,owners=paths) for c,paths in owners.items() if len(paths)>1]
    return dict(files=len(fs.files),directories=len(fs.directories),overlaps=overlaps,all_directory_chains=fs.directories,total_owned_clusters=len(owners),declared_free_but_owned=[c for c in owners if struct.unpack_from('<H',fs.fat,c*2)[0]==0])

def main():
    storage(extra=64<<20);rows={}
    # Do not read the live private disk; immutable base plus archived deltas.
    for name,delta in [('master',None),('v65-problem',O/'boot/private-v65.delta.gz'),('v66-repaired',O/'boot/private-repaired.delta.gz')]:
        fs=AuditFAT(MASTER if delta is None else None,delta)
        try:rows[name]=audit(fs)
        finally:fs.close()
        print(name,'crosslinks',len(rows[name]['overlaps']),rows[name]['overlaps'][:10],flush=True)
    save('boot/allocation-with-directories.json',rows)

if __name__=='__main__':main()
