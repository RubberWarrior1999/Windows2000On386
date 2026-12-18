"""Supplement PE/NE inventory with LE objects, DOS load images and COM files."""
import io
import json
import struct
import subprocess
from pathlib import Path
import audit_operand_prefixes_v48 as audit
import build_direct_iso_v31 as media
import direct_386_backend as d
O=d.R/'reports/address-prefix-v49';U=lambda b,n:struct.unpack_from('<I',b,n)[0]
BASE_PARTS=audit.parts


def extra_parts(raw,legacy):
    if not legacy:return BASE_PARTS(raw,False)
    if len(raw)<64 or raw[:2]!=b'MZ':
        return [dict(name='COM-initial-CS',address=0x100,default_bits=16,raw=raw,file_offset=0)],'DOS-COM-initial16'
    h=U(raw,0x3c);sig=raw[h:h+2]
    if sig==b'NE':return BASE_PARTS(raw,True)
    if sig in [b'LE',b'LX']:
        assert raw[h+2:h+4]==b'\0\0'
        object_table=h+U(raw,h+0x40);count=U(raw,h+0x44);page_map=h+U(raw,h+0x48)
        page_size=U(raw,h+0x28);data_start=U(raw,h+0x80);page_count=U(raw,h+0x14)
        assert 0<count<4096 and page_size==4096 and object_table+count*24<=len(raw)
        answer=[]
        for obj in range(count):
            size,base,flags,index,pages,reserved=struct.unpack_from('<6I',raw,object_table+obj*24)
            if not flags&4 or not pages:continue
            assert size<=64*1024*1024 and index>=1
            blob=bytearray();maps=[];unsupported=False
            for n in range(pages):
                at=page_map+(index-1+n)*(4 if sig==b'LE' else 8)
                if sig==b'LE':
                    number=int.from_bytes(raw[at:at+3],'big');kind=raw[at+3]
                    file_at=data_start+(number-1)*page_size
                    length=(U(raw,h+0x2c) or page_size) if number==page_count else page_size
                else:
                    off,length,kind=struct.unpack_from('<IHH',raw,at);file_at=data_start+(off<<U(raw,h+0x2c))
                if kind==3:chunk=bytes(page_size)
                elif kind==0:
                    assert 0<=file_at<=len(raw) and file_at+length<=len(raw)
                    chunk=raw[file_at:file_at+length].ljust(page_size,b'\0')
                else:unsupported=True;break
                maps.append(dict(object_page=n,file_offset=file_at,bytes=length,kind=kind));blob.extend(chunk)
            if unsupported:continue
            answer.append(dict(name='object-%d'%(obj+1),address=base,default_bits=32 if flags&0x2000 else 16,
                               raw=bytes(blob[:size]),file_offset=0,object_flags=flags,page_mappings=maps))
        return answer,sig.decode()
    # Only the initial DOS load image is decoded. Protected/unreal mode
    # transitions and code/data authority remain separate gates.
    paragraphs=struct.unpack_from('<H',raw,8)[0];start=paragraphs*16
    last,pages=struct.unpack_from('<HH',raw,2);end=(pages-1)*512+last if last else pages*512
    if not 0<start<end<=len(raw):return [],'UNSUPPORTED-DOS-MZ'
    return [dict(name='DOS-initial-load-image',address=0,default_bits=16,raw=raw[start:end],file_offset=start)],'DOS-MZ-initial16'


def main():
    O.mkdir(exist_ok=True);dest=O/'legacy';dest.mkdir(exist_ok=True)
    sources=json.loads((audit.O/'sources.json').read_text());rows=[]
    for row in sources['legacy']:
        raw=Path(row['path']).read_bytes();sig=raw[U(raw,0x3c):U(raw,0x3c)+2] if raw[:2]==b'MZ' and len(raw)>=64 else b''
        if sig==b'NE':continue  # Already decoded per segment in the frozen index.
        row=dict(row,legacy=True,sha256=d.sha(raw));rows.append(row)
    cd=media.pycdlib.PyCdlib();cd.open(sources['iso'])
    extensions={'.com','.co_','.386','.38_','.vxd','.vx_'}
    for parent,dirs,files in cd.walk(iso_path='/I386'):
        for name in files:
            if Path(name).suffix.lower() not in extensions:continue
            path=parent.rstrip('/')+'/'+name;folder=dest/d.sha(path.encode())[:16];folder.mkdir(exist_ok=True)
            src=folder/name;buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);src.write_bytes(buf.getvalue());payload=src
            if name.endswith('_'):
                payload=folder/'expanded.bin';q=subprocess.run(['C:/Windows/System32/expand.exe',str(src),str(payload)],capture_output=True,creationflags=0x08000000);assert q.returncode==0
            rows.append(dict(module=name,path=str(payload),sha256=d.sha(payload.read_bytes()),legacy=True,locations=[path]))
    cd.close();original=audit.parts;audit.parts=extra_parts
    reports=[]
    try:
        for row in rows:
            try:r=audit.scan(row)
            except (AssertionError,ValueError,struct.error) as ex:
                reports.append(dict(module=row['module'],source=row['path'],locations=row['locations'],status='UNSUPPORTED_LAYOUT',reason=str(ex)));continue
            path=dest/(row['sha256']+'.json');audit.write(path,r)
            reports.append(dict(module=row['module'],sha256=row['sha256'],source=row['path'],format=r['format'],counts=r['counts'],report=str(path),locations=row['locations'],
                status='INITIAL_LAYOUT_INVENTORY_ONLY',execution_modes=['real initial / V86 under NTVDM; transitions require CFG proof'] if r['format'].startswith('DOS') else ['protected objects; BIG flag controls default size; aliases require independent roots']))
    finally:audit.parts=original
    audit.write(O/'legacy-inventory.json',dict(status='SUPPLEMENTAL_LE_DOS_COM_INVENTORY_NOT_ADMISSION',modules=reports,
          note='LE/LX page/object mappings decoded for uncompressed/zero pages. Iterated/range pages are not silently decoded. DOS only initial load layout is modeled; code/data and protected-mode transitions remain unproved.',
          source_ISO=sources['iso'],source_ISO_sha256=sources['iso_sha256'],ISO_changes=0))
    print('LEGACY SUPPLEMENT',len(reports),'images',flush=True)


if __name__=='__main__':main()
