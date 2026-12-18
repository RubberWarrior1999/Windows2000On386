"""Bounded read-only FAT16 path lookup for progress; not an ownership audit."""
import struct
from pathlib import Path

class FATPaths:
    def __init__(self,source):
        self.f=source if hasattr(source,'read') else Path(source).open('rb');self.read_calls=0;self.read_bytes=0;self.directories={}
        m=self.read(0,512);assert m[510:512]==b'\x55\xaa';self.base=struct.unpack_from('<I',m,454)[0]*512;b=self.read(self.base,512);assert b[510:512]==b'\x55\xaa'
        self.bps=struct.unpack_from('<H',b,11)[0];self.spc=b[13];self.res=struct.unpack_from('<H',b,14)[0];self.nf=b[16];self.entries=struct.unpack_from('<H',b,17)[0];self.spf=struct.unpack_from('<H',b,22)[0];assert self.bps==512 and self.spc and self.spf and self.nf in (1,2)
        self.fat=self.read(self.base+self.res*self.bps,self.spf*self.bps);self.rootat=self.base+(self.res+self.nf*self.spf)*self.bps;self.dataat=self.rootat+((self.entries*32+self.bps-1)//self.bps)*self.bps;self.cb=self.bps*self.spc
        self.directories['']=self.read(self.rootat,self.entries*32)
    def read(self,at,n):
        assert at>=0 and n>=0;self.f.seek(at);raw=self.f.read(n);self.read_calls+=1;self.read_bytes+=len(raw)
        if len(raw)!=n:raise ValueError('Short disk read')
        return raw
    def clusters(self,c):
        seen=set()
        while c<0xfff8:
            if c<2 or c*2+2>len(self.fat) or c in seen or c==0xfff7:raise ValueError('Invalid or cyclic FAT chain')
            seen.add(c);yield c;c=struct.unpack_from('<H',self.fat,c*2)[0]
    def lookup(self,path):
        components=path.upper().split('/');assert components[0]=='' and all(p and p not in ('.','..') for p in components[1:]);directory=''
        for index,name in enumerate(components[1:]):
            found=None
            for at in range(0,len(self.directories[directory]),32):
                e=self.directories[directory][at:at+32]
                if e[0]==0:break
                if e[0]==0xe5 or e[11]==15 or e[11]&8:continue
                n=e[:8].decode('ascii',errors='strict').rstrip();ext=e[8:11].decode('ascii',errors='strict').rstrip();n+=('.'+ext if ext else '')
                if n==name:found=dict(cluster=struct.unpack_from('<H',e,26)[0],size=struct.unpack_from('<I',e,28)[0],directory=bool(e[11]&16));break
            if found is None:raise FileNotFoundError(path)
            if index==len(components)-2:return found
            if not found['directory']:raise NotADirectoryError(path)
            directory+='/'+name
            if directory not in self.directories:
                pieces=[]
                for c in self.clusters(found['cluster']):
                    if len(pieces)*self.cb>=4<<20:raise ValueError('Directory lookup budget exhausted')
                    pieces.append(self.read(self.dataat+(c-2)*self.cb,self.cb))
                self.directories[directory]=b''.join(pieces)
        raise FileNotFoundError(path)
    def exists(self,path):
        try:self.lookup(path);return True
        except FileNotFoundError:return False
    def content(self,path,limit=None,max_bytes=4<<20):
        e=self.lookup(path);assert not e['directory'];needed=e['size'] if limit is None else min(e['size'],limit)
        if needed>max_bytes:raise ValueError('File read budget exhausted')
        if not needed:return b''
        parts=[];remaining=needed
        for c in self.clusters(e['cluster']):
            n=min(self.cb,remaining);parts.append(self.read(self.dataat+(c-2)*self.cb,n));remaining-=n
            if not remaining:return b''.join(parts)
        raise ValueError('Truncated FAT file')
    def close(self):self.f.close()
