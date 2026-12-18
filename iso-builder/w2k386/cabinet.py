"""CAB metadata and MSZIP framing. No module import performs file writes."""
from pathlib import Path
import struct
import zlib
from .util import relative_name

def parse(path):
    path=Path(path);raw=path.read_bytes()
    if len(raw)<36 or raw[:4]!=b'MSCF':raise ValueError('Invalid cabinet: '+path.name)
    size,files_at=struct.unpack_from('<I',raw,8)[0],struct.unpack_from('<I',raw,16)[0]
    folders,files,flags,set_id,index=struct.unpack_from('<5H',raw,26)
    if size!=len(raw) or flags&~7 or not 0<folders<4096:raise ValueError('Unsupported cabinet header')
    p=36;folder_reserved=data_reserved=0
    if flags&4:
        header_reserved,folder_reserved,data_reserved=struct.unpack_from('<HBB',raw,p)
        p+=4+header_reserved
    links=[]
    for _ in range(2*bool(flags&1)+2*bool(flags&2)):
        stop=raw.index(0,p);links.append(raw[p:stop].decode('cp1252'));p=stop+1
    folder_table=p;items=[]
    for i in range(folders):
        field=p+i*(8+folder_reserved)
        start,count,compression=struct.unpack_from('<IHH',raw,field);at=start;blocks=[]
        for _ in range(count):
            checksum,compressed,uncompressed=struct.unpack_from('<IHH',raw,at)
            end=at+8+data_reserved+compressed
            if end>len(raw) or uncompressed>32768:raise ValueError('Invalid cabinet block')
            blocks.append(dict(offset=at,compressed=compressed,uncompressed=uncompressed,checksum=checksum));at=end
        items.append(dict(index=i,field=field,start=start,end=at,compression=compression,blocks=blocks))
    at=files_at;entries=[]
    for _ in range(files):
        length,offset,folder,date,time,attributes=struct.unpack_from('<II4H',raw,at)
        stop=raw.index(0,at+16);name=raw[at+16:stop].decode('cp1252')
        relative_name(name)
        if '/' in name:raise ValueError('Nested cabinet member requires a separate profile')
        if folder<0xfffd and folder>=folders:raise ValueError('Invalid member folder')
        entries.append(dict(name=name,size=length,offset=offset,folder=folder,field=at,date=date,time=time,attributes=attributes));at=stop+1
    first=min(x['start'] for x in items)
    if at>first or first>len(raw):raise ValueError('Overlapping cabinet tables')
    return dict(name=path.name.upper(),path=path,flags=flags,set_id=set_id,index=index,folder_reserved=folder_reserved,data_reserved=data_reserved,folders=items,entries=entries,links=links,prefix_bytes=first,bytes=len(raw))

def node(cab,entry):
    i=entry['folder']
    if i==0xfffd:i=0
    elif i==0xfffe:i=len(cab['folders'])-1
    elif i==0xffff:
        if len(cab['folders'])!=1:raise ValueError('Ambiguous continued folder')
        i=0
    return cab['name'],i

def logical_chains(cabs):
    before={};after={}
    for cab in cabs.values():
        if any(x['folder'] in (0xfffe,0xffff) for x in cab['entries']):
            if not cab['flags']&2:raise ValueError('Missing cabinet continuation link')
            nxt=cab['links'][-2].upper();relative_name(nxt)
            if nxt not in cabs:raise ValueError('Missing next cabinet: '+nxt)
            if cabs[nxt]['set_id']!=cab['set_id'] or cabs[nxt]['index']!=cab['index']+1:raise ValueError('Cabinet set/order mismatch')
            a=(cab['name'],len(cab['folders'])-1);b=(nxt,0)
            if a in after or b in before:raise ValueError('Duplicate cabinet continuation')
            after[a]=b;before[b]=a
    result=[];seen=set()
    for name,cab in cabs.items():
        for i in range(len(cab['folders'])):
            current=(name,i)
            if current in before or current in seen:continue
            chain=[]
            while current is not None:
                if current in seen:raise ValueError('Cabinet continuation cycle')
                seen.add(current);chain.append(current);current=after.get(current)
            result.append(chain)
    if len(seen)!=sum(len(c['folders']) for c in cabs.values()):raise ValueError('Unrooted cabinet continuation')
    return result

def members(cabs,chain):
    entries={}
    for name,index in chain:
        for entry in cabs[name]['entries']:
            if node(cabs[name],entry)!=(name,index):continue
            key=(entry['offset'],entry['name'].casefold())
            if key in entries:
                if entries[key]['size']!=entry['size']:raise ValueError('Continued member size mismatch')
            else:entries[key]=dict(entry,owner=name)
    result=sorted(entries.values(),key=lambda x:x['offset']);cursor=0;names=set()
    for entry in result:
        if entry['offset']!=cursor or entry['name'].casefold() in names:raise ValueError('Ambiguous or non-contiguous logical folder')
        names.add(entry['name'].casefold());cursor+=entry['size']
    expected=sum(b['uncompressed'] for n,i in chain for b in cabs[n]['folders'][i]['blocks'])
    if cursor!=expected:raise ValueError('Logical-folder coverage mismatch')
    return result

def compress(raw):
    result=[];history=b''
    for at in range(0,len(raw),32768):
        block=raw[at:at+32768]
        c=zlib.compressobj(9,zlib.DEFLATED,-15,zdict=history) if history else zlib.compressobj(9,zlib.DEFLATED,-15)
        payload=b'CK'+c.compress(block)+c.flush()
        if len(payload)>65535:raise ValueError('Oversized MSZIP block')
        result.append((payload,len(block)));history=(history+block)[-32768:]
    return result

def checksum(raw):
    value=0
    full=len(raw)&~3
    for at in range(0,full,4):value^=int.from_bytes(raw[at:at+4],'little')
    # CAB's CSUMCompute packs the final 1..3 bytes in big-endian order.
    # Full DWORDs are little-endian; treating the tail alike is incorrect.
    value^=int.from_bytes(raw[full:],'big')
    return value

def data_block(payload,uncompressed):
    header=struct.pack('<HH',len(payload),uncompressed)
    return struct.pack('<I',checksum(header+payload))+header+payload

def split_streams(blocks,chain,cuts):
    if len(cuts)!=len(chain)-1 or sorted(cuts)!=cuts:raise ValueError('Invalid cabinet cut map')
    streams={p:[] for p in chain}
    for number,(payload,uncompressed) in enumerate(blocks):
        first=sum(c<number for c in cuts);owners=[first];last=first
        while last<len(cuts) and cuts[last]==number:last+=1;owners.append(last)
        if len(payload)<len(owners):raise ValueError('Too many cabinet fragments')
        at=0
        for j,owner in enumerate(owners):
            end=len(payload) if j==len(owners)-1 else at+(len(payload)-at)//(len(owners)-j)
            streams[chain[owner]].append(data_block(payload[at:end],uncompressed if j==len(owners)-1 else 0));at=end
    return streams

def rebuild(cab,streams,changes):
    if cab['data_reserved'] and any(n==cab['name'] for n,i in streams):raise ValueError('CFDATA reserved contract not certified')
    raw=cab['path'].read_bytes();out=bytearray(raw[:cab['prefix_bytes']])
    for folder in cab['folders']:
        key=(cab['name'],folder['index']);replacement=streams.get(key)
        if replacement is None:payload=raw[folder['start']:folder['end']];count=len(folder['blocks']);typ=folder['compression']
        else:payload=b''.join(replacement);count=len(replacement);typ=1
        struct.pack_into('<IHH',out,folder['field'],len(out),count,typ);out.extend(payload)
    for entry in cab['entries']:
        value=changes.get((cab['name'],entry['field']))
        if value is not None:struct.pack_into('<II',out,entry['field'],*value)
    struct.pack_into('<I',out,8,len(out));return bytes(out)
