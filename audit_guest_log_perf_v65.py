"""Read exact private FAT16 log bytes from verified CAS blocks, without a RAW."""
import functools
import gzip
import hashlib
import json
import struct
from perf_storage_v59 import R,OUT as STORE,sha

OUT=R/'reports/performance-v65'


class CAS:
    def __init__(self,manifest):
        self.manifest=manifest;self.record=json.loads(manifest.read_text())
        self.block=self.record['block_bytes'];self.verified=set()

    @functools.lru_cache(maxsize=8)
    def chunk(self,index):
        item=self.record['chunks'][index]
        data=bytes(item['bytes']) if item['zero'] else gzip.decompress(
            (__import__('pathlib').Path(self.record['objects'])/(item['SHA256']+'.gz')).read_bytes())
        assert len(data)==item['bytes'] and hashlib.sha256(data).hexdigest()==item['SHA256']
        self.verified.add(index);return data

    def read(self,at,n):
        assert 0<=at<=self.record['bytes'] and n>=0 and at+n<=self.record['bytes']
        result=bytearray()
        while n:
            index,offset=divmod(at,self.block);amount=min(n,self.block-offset)
            result.extend(self.chunk(index)[offset:offset+amount]);at+=amount;n-=amount
        return bytes(result)


def analyze(trial,revision=False):
    prefix='v65r3' if revision=='r3' else 'v65r2' if revision else 'v65'
    manifest=STORE/f'{prefix}-consumer-b{trial}-disk-CAS.json';stream=CAS(manifest)
    base=struct.unpack_from('<I',stream.read(0,512),454)[0]*512
    boot=stream.read(base,512);bps=struct.unpack_from('<H',boot,11)[0];spc=boot[13]
    reserved=struct.unpack_from('<H',boot,14)[0];copies=boot[16]
    entries=struct.unpack_from('<H',boot,17)[0];spf=struct.unpack_from('<H',boot,22)[0]
    assert bps==512 and copies==2
    fat1=stream.read(base+reserved*bps,spf*bps)
    fat2=stream.read(base+(reserved+spf)*bps,spf*bps)
    rootat=base+(reserved+copies*spf)*bps;root=stream.read(rootat,entries*32)
    dataat=rootat+((entries*32+bps-1)//bps)*bps
    matches=[root[i:i+32] for i in range(0,len(root),32) if root[i:i+11]==b'B65LAB  TXT']
    assert len(matches)==1
    entry=matches[0];cluster=struct.unpack_from('<H',entry,26)[0];size=struct.unpack_from('<I',entry,28)[0]
    seen=set();chunks=[];layout=[]
    while 2<=cluster<0xfff8:
        assert cluster not in seen;seen.add(cluster)
        raw=stream.read(dataat+(cluster-2)*spc*bps,spc*bps);chunks.append(raw)
        layout.append(dict(cluster=cluster,file_offset=(len(chunks)-1)*len(raw),SHA256=hashlib.sha256(raw).hexdigest()))
        cluster=struct.unpack_from('<H',fat1,cluster*2)[0]
    raw=b''.join(chunks)[:size]
    stored=json.loads((STORE/f'windows/{prefix}-consumer-b{trial}/result.json').read_text())['log']
    assert raw.decode(errors='replace')==stored
    bad=[i for i,b in enumerate(raw) if b not in [9,10,13] and not 32<=b<127]
    sectors=sorted({i//512 for i in bad})
    contiguous=[]
    for number in sectors:
        if contiguous and number==contiguous[-1][-1]+1:contiguous[-1].append(number)
        else:contiguous.append([number])
    # Reuse the established FAT walker with a read-only CAS-backed view.
    from recover_windows_v57x import FAT16
    view=FAT16.__new__(FAT16)
    for key,value in dict(base=base,bps=bps,spc=spc,res=reserved,nf=copies,entries=entries,
        spf=spf,fat=fat1,rootat=rootat,dataat=dataat,files={},read=stream.read).items():setattr(view,key,value)
    view.walk(root,rootat)
    crosslinks=[]
    for name,record in view.files.items():
        overlap=seen.intersection(view.clusters(record['cluster'])) if record['cluster']>=2 else set()
        if name!='/B65LAB.TXT' and overlap:crosslinks.append(dict(path=name,clusters=sorted(overlap)))
    needles=[]
    for sector in sectors:
        for within in [0,128,256,384]:
            at=sector*512+within;needle=raw[at:at+64]
            if len(needle)==64 and len(set(needle))>=12 and sum(b not in [9,10,13] and not 32<=b<127 for b in needle)>32:
                needles.append((at,needle))
    hive_matches=[]
    for name,record in view.files.items():
        if '/CONFIG/' not in name and not name.endswith('/NTUSER.DAT'):continue
        if record['size']>16<<20:continue
        data=view.content(name)
        for at,needle in needles:
            found=data.find(needle)
            if found>=0:hive_matches.append(dict(log_file_offset=at,path=name,other_file_offset=found,
                matching_bytes=64,other_file_SHA256=hashlib.sha256(data).hexdigest()))
    folder=(OUT/('revision-r3' if revision=='r3' else 'revision-r2') if revision else OUT)/f'windows/b{trial}';(folder/'log-exact.bin').write_bytes(raw)
    result=dict(trial=trial,manifest=str(manifest),manifest_SHA256=sha(manifest),
        disk_snapshot_SHA256=stream.record['SHA256'],verified_CAS_blocks=sorted(stream.verified),
        full_disk_reverified_here=False,FAT_copies_equal=fat1==fat2,FAT_chain_acyclic=True,
        directory_size=size,raw_log_SHA256=hashlib.sha256(raw).hexdigest(),stored_decoding_matches=True,
        nontext_byte_count=len(bad),first_nontext_file_offset=bad[0] if bad else None,
        sectors_with_nontext=sectors,sector_ranges=[dict(first=x[0],last=x[-1]) for x in contiguous],
        cluster_layout=layout,clean_shutdown=False,
        cluster_bytes=spc*bps,other_files_sharing_log_clusters=crosslinks,
        exact_64_byte_matches_in_registry_files=hive_matches,
        conclusion='Nontext bytes already occur in the extracted raw log from the saved guest disk; not introduced by JSON decoding. Exact writer/cache/storage cause remains unproved.',
        physical_sector_corruption_proved=False,guest_file_repaired=False,production_promoted=False)
    (folder/'log-integrity.json').write_text(json.dumps(result,indent=2))
    print('V65_RAW_LOG',trial,'r2',revision,size,'nontext',len(bad),'sectors',sectors,'crosslinks',crosslinks,'FAT equal',fat1==fat2,flush=True)


if __name__=='__main__':
    analyze(1);analyze(2)
    import sys
    if '--r2' in sys.argv:analyze(2,revision=True)
    if '--r3' in sys.argv:analyze(1,revision='r3')
