"""Deterministic mode12 planar data rendering; never a host screenshot."""
from pathlib import Path
import gzip,json,struct,zlib,binascii
R=Path(__file__).resolve().parent;folder=R/'reports/atomic-contracts-v61/DXTMSFT/research-v66/boot/native-batch-r1-reboot';meta=json.loads((folder/'VGA.json').read_text());assert meta['BDA']['mode']==18;raw=gzip.decompress((folder/'VGA-VRAM.bin.gz').read_bytes());start=meta['display_start']*4
palette=[(0,0,0),(0,0,170),(0,170,0),(0,170,170),(170,0,0),(170,0,170),(170,85,0),(170,170,170),(85,85,85),(85,85,255),(85,255,85),(85,255,255),(255,85,85),(255,85,255),(255,255,85),(255,255,255)];pixels=bytearray()
for y in range(480):
    pixels.append(0)
    for group in range(80):
        at=(start+(y*80+group)*4)&(len(raw)-1);planes=raw[at:at+4]
        for bit in range(7,-1,-1):color=sum(((planes[p]>>bit)&1)<<p for p in range(4));pixels.extend(palette[color])
def chunk(name,data):return struct.pack('>I',len(data))+name+data+struct.pack('>I',binascii.crc32(name+data)&0xffffffff)
png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',640,480,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(pixels))+chunk(b'IEND',b'');(folder/'mode12-planar-decoded.png').write_bytes(png);print('Retained VGA mode12 decoded without host GUI',len(png),flush=True)
