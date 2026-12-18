"""Conventional 640x480 planar reconstruction; preserve raw device evidence."""
import binascii,gzip,struct,sys,zlib
from pathlib import Path

def render(source):
 v=gzip.decompress(source.read_bytes());colors=[(0,0,0),(0,0,170),(0,170,0),(0,170,170),(170,0,0),(170,0,170),(170,85,0),(170,170,170),(85,85,85),(85,85,255),(85,255,85),(85,255,255),(255,85,85),(255,85,255),(255,255,85),(255,255,255)];scan=bytearray()
 for y in range(480):
  scan.append(0)
  for x in range(640):
   at=(y*80+x//8)*4;mask=128>>(x&7);scan.append(sum((bool(v[at+p]&mask)<<p) for p in range(4)))
 def chunk(k,d):return struct.pack('>I',len(d))+k+d+struct.pack('>I',binascii.crc32(k+d)&0xffffffff)
 png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',640,480,8,3,0,0,0))+chunk(b'PLTE',bytes(c for rgb in colors for c in rgb))+chunk(b'IDAT',zlib.compress(bytes(scan)))+chunk(b'IEND',b'')
 target=source.with_suffix('.planar-diagnostic.png');target.write_bytes(png);return target
if __name__=='__main__':print(render(Path(sys.argv[1])))
