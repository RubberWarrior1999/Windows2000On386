"""Compare corruption with initial sectors through CAS, without restoring a RAW."""
import hashlib,json,struct
from audit_guest_log_perf_v65 import CAS
from perf_storage_v59 import R,OUT as STORE,sha
from recover_windows_v57x import FAT16
from cleanup_media_perf_v62 import KEEP
from storage_budget_v66 import OUT
from io_patterns_v66 import cases


def view(stream):
    base=struct.unpack_from('<I',stream.read(0,512),454)[0]*512;b=stream.read(base,512)
    bps=struct.unpack_from('<H',b,11)[0];spc=b[13];res=struct.unpack_from('<H',b,14)[0];nf=b[16];entries=struct.unpack_from('<H',b,17)[0];spf=struct.unpack_from('<H',b,22)[0]
    rootat=base+(res+nf*spf)*bps;dataat=rootat+((entries*32+bps-1)//bps)*bps
    fs=FAT16.__new__(FAT16)
    for key,value in dict(base=base,bps=bps,spc=spc,res=res,nf=nf,entries=entries,spf=spf,rootat=rootat,dataat=dataat,files={},fat=stream.read(base+res*bps,spf*bps),read=stream.read).items():setattr(fs,key,value)
    fs.walk(stream.read(rootat,entries*32),rootat);return fs


def main():
    stream=CAS(STORE/'v66-io-run02-disk-CAS.json');fs=view(stream);initial=FAT16(KEEP);records=[]
    try:
        for case in cases():
            path=case['path'];actual=fs.content(path);expected=case['expected']
            if actual==expected:continue
            clusters=fs.clusters(fs.files[path]['cluster']);old=b''.join(initial.read(fs.dataat+(c-2)*fs.spc*512,fs.spc*512) for c in clusters)[:len(actual)]
            bad=[i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y]
            owners=[]
            for name,entry in initial.files.items():
                overlap=set(clusters).intersection(initial.clusters(entry['cluster'])) if entry['cluster']>=2 else set()
                if overlap:owners.append(dict(path=name,clusters=sorted(overlap)))
            sectors=[]
            for at in range(0,len(actual),512):
                a,e,o=actual[at:at+512],expected[at:at+512],old[at:at+512]
                sectors.append(dict(file_sector=at//512,expected=a==e,initial_unchanged=a==o,
                    bad_bytes=sum(x!=y for x,y in zip(a,e)),bad_bytes_equal_initial=sum(a[i]==o[i] for i in range(len(a)) if a[i]!=e[i])))
            unique=OUT/'io-diagnostic/unique-file-evidence';unique.mkdir(exist_ok=True);digest=hashlib.sha256(actual).hexdigest();artifact=unique/(digest+'.bin')
            if artifact.exists():assert artifact.read_bytes()==actual
            else:artifact.write_bytes(actual)
            records.append(dict(path=path,clusters=clusters,initial_cluster_owners=owners,mismatching_bytes=len(bad),
                mismatching_bytes_equal_initial=sum(actual[i]==old[i] for i in bad),sectors=sectors,
                exact_negative_artifact=str(artifact),SHA256=digest,expected_SHA256=hashlib.sha256(expected).hexdigest()))
    finally:initial.close()
    out=dict(status='OBSERVATIONS_NOT_WRITER_IDENTIFICATION',manifest_SHA256=sha(STORE/'v66-io-run02-disk-CAS.json'),
        protected_initial_disk_SHA256='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',records=records,
        full_RAW_reconstructed=False,new_capture_created=False)
    (OUT/'io-diagnostic/run02/initial-sector-comparison.json').write_text(json.dumps(out,indent=2))
    print(json.dumps([{k:v for k,v in x.items() if k!='sectors'} for x in records],indent=2))


if __name__=='__main__':main()
