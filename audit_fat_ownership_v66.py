"""Count file AND directory cluster ownership, excluding dot aliases."""
import collections,hashlib,json,struct
from recover_windows_v57x import FAT16
from perf_storage_v59 import R,sha
from cleanup_media_perf_v62 import KEEP
from storage_budget_v66 import OUT


def file_hash(fs,path):
    entry=fs.files[path];remaining=entry['size'];digest=hashlib.sha256()
    for c in fs.clusters(entry['cluster']):
        take=min(remaining,fs.spc*fs.bps)
        if take:digest.update(fs.read(fs.dataat+(c-2)*fs.spc*fs.bps,take));remaining-=take
    assert remaining==0,('SHORT_CHAIN',path,remaining)
    return digest.hexdigest()


def audit(fs,hashes=False):
    owners=collections.defaultdict(list);directories={};short=[]
    def descend(raw,path='',ancestors=frozenset()):
        for at in range(0,len(raw),32):
            e=raw[at:at+32]
            if not e[0]:break
            if e[0]==0xe5 or e[11]==15 or e[11]&8:continue
            name=e[:8].decode('ascii',errors='replace').rstrip();ext=e[8:11].decode('ascii',errors='replace').rstrip()
            if name in ('.','..'):continue
            name=path+'/'+name+('.'+ext if ext else '');c=struct.unpack_from('<H',e,26)[0]
            if e[11]&16:
                chain=fs.clusters(c);assert not set(chain).intersection(ancestors),('DIRECTORY_CYCLE',name)
                directories[name]=chain
                for x in chain:owners[x].append(dict(path=name,kind='directory'))
                descend(fs.chain(c),name,ancestors|frozenset(chain))
    descend(fs.read(fs.rootat,fs.entries*32))
    contents={}
    for path,entry in fs.files.items():
        chain=fs.clusters(entry['cluster']);capacity=len(chain)*fs.spc*fs.bps
        for c in chain:owners[c].append(dict(path=path,kind='file'))
        if capacity<entry['size']:short.append(dict(path=path,capacity=capacity,bytes=entry['size']))
        elif hashes:contents[path]=file_hash(fs,path)
    other=fs.read(fs.base+(fs.res+fs.spf)*fs.bps,fs.spf*fs.bps)
    boot=fs.read(fs.base,512);sectors=struct.unpack_from('<H',boot,19)[0] or struct.unpack_from('<I',boot,32)[0]
    metadata=fs.res+fs.nf*fs.spf+(fs.entries*32+fs.bps-1)//fs.bps
    maximum=(sectors-metadata)//fs.spc+1
    cells={c:struct.unpack_from('<H',fs.fat,2*c)[0] for c in range(2,min(maximum+1,len(fs.fat)//2))}
    return dict(files=len(fs.files),directories=len(directories),crosslinked_clusters={str(c):v for c,v in owners.items() if len(v)>1},
        short_chains=short,FAT_copies_equal=other==fs.fat,logical_file_SHA256=contents,
        volume_data_cluster_count=maximum-1,
        orphan_allocated_clusters=[c for c,value in cells.items() if value and value!=0xfff7 and c not in owners],
        owned_clusters_marked_free=[c for c in owners if cells.get(c)==0],
        invalid_cluster_links={str(c):value for c,value in cells.items() if 2<=value<0xfff0 and value>maximum},
        marked_bad_clusters=[c for c,value in cells.items() if value==0xfff7],
        all_file_and_directory_owners_included=True,dot_directory_aliases_excluded=True)


def main():
    fs=FAT16(KEEP)
    try:result=audit(fs)
    finally:fs.close()
    result.update(source=str(KEEP),expected_source_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',source_modified=False)
    (OUT/'io-diagnostic/protected-source-FAT-complete-audit.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({k:v for k,v in result.items() if k!='logical_file_SHA256'},indent=2))


if __name__=='__main__':main()
