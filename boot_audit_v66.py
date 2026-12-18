"""Read-only whole-disk geometry/FAT consistency comparison before any retry."""
import struct,collections
from v66_common import *
from prepare_movzx_windows_v47 import FAT16
def audit(path):
    with path.open('rb') as f:mbr=f.read(512)
    parts=[]
    for n in range(4):
        at=446+16*n;status,typ=mbr[at],mbr[at+4];lba,sectors=struct.unpack_from('<II',mbr,at+8)
        if sectors:parts.append(dict(index=n,status=status,type=typ,start_LBA=lba,sectors=sectors,CHS_start=mbr[at+1:at+4].hex(),CHS_end=mbr[at+5:at+8].hex()))
    fs=FAT16(path)
    try:
        boot=fs.read(fs.base,512);bpb=dict(bytes_per_sector=fs.bps,sectors_per_cluster=fs.spc,reserved=fs.res,FATs=fs.nf,sectors_per_FAT=fs.spf,hidden_sectors=struct.unpack_from('<I',boot,28)[0],heads=struct.unpack_from('<H',boot,26)[0],sectors_per_track=struct.unpack_from('<H',boot,24)[0]);fats=[fs.read(fs.base+(fs.res+n*fs.spf)*fs.bps,len(fs.fat)) for n in range(fs.nf)]
        owners={};overlaps=[];bad=[]
        for name,e in fs.files.items():
            chain=fs.clusters(e['cluster'])
            if len(chain)*fs.spc*fs.bps<e['size']:bad.append(dict(path=name,reason='chain shorter than file'))
            for cluster in chain:
                if cluster in owners and owners[cluster]!=name:overlaps.append(dict(cluster=cluster,first=owners[cluster],second=name))
                owners[cluster]=name
        return dict(path=str(path),logical_bytes=path.stat().st_size,MBR_sha256=hashlib.sha256(mbr).hexdigest(),partitions=parts,BPB=bpb,boot_sector_sha256=hashlib.sha256(boot).hexdigest(),FATs_equal=len({hashlib.sha256(f).hexdigest() for f in fats})==1,FAT_sha256=[hashlib.sha256(f).hexdigest() for f in fats],files=len(fs.files),overlaps=overlaps,bad_chains=bad,first_FAT_words=fs.fat[:16].hex())
    finally:fs.close()
def main():
    storage();rows=[audit(p) for p in (MASTER,PRIVATE)];save('boot/disk-audit.json',dict(rows=rows,read_only=True));print([(r['path'],r['FATs_equal'],len(r['overlaps']),len(r['bad_chains'])) for r in rows],flush=True)
if __name__=='__main__':main()
