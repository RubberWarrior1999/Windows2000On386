"""Bijective FAT16 cluster permutation on a new checkpoint clone only.

All file contents, attributes, timestamps and LFNs survive. Boot files and all
directories move below the legacy 504 MiB CHS boundary. No OS code is patched.
"""
import hashlib,json,struct,shutil,sys,argparse
from pathlib import Path
from recover_windows_v57x import R,O,FAT16,locked_copy
from investigate_boot_v58 import OUT

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--extended',action='store_true');args=ap.parse_args()
    case=OUT/('chs-extended-checkpoint' if args.extended else 'chs-checkpoint');case.mkdir(exist_ok=False);base=O/'native-functional-baseline';src=base/'disk.img';dest=case/'disk.img'
    sha=locked_copy(src,dest);assert sha=='9f099c52b270aab6ddb5ecd45c0ba970f58f82715cba0053461e480afe268ec6'
    fs=FAT16(src);cb=fs.spc*fs.bps;dirs=set();seen=set()
    def directory(data):
        for n in range(0,len(data),32):
            e=data[n:n+32]
            if e[0]==0:break
            if e[0]==0xe5 or e[11]==15 or e[11]&8 or e[:1]==b'.':continue
            if e[11]&16:
                c=struct.unpack_from('<H',e,26)[0];assert c not in seen;seen.add(c);chain=fs.clusters(c);dirs.update(chain);directory(fs.chain(c))
    root=fs.read(fs.rootat,fs.entries*32);directory(root)
    selected=[]
    for path,e in fs.files.items():
        if path.count('/')==1 and not path.startswith(('/PAGEFILE','/B47')) or path.startswith('/WINNT.1/SYSTEM32/CONFIG/') or path.startswith('/WINNT.1/SYSTEM32/DRIVERS/') or path in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/KDCOM.DLL','/WINNT.1/SYSTEM32/BOOTVID.DLL'] or path.startswith('/WINNT.1/SYSTEM32/') and path.count('/')==3 and path.endswith(('.NLS','.FON')):selected.append(path)
    if args.extended:
        selected=sorted(set(selected)|{p for p in fs.files if p.startswith(('/WINNT.1/FONTS/','/WINNT.1/SYSTEM/','/WINNT.1/INF/'))})
    priority=sorted(dirs|{c for p in selected for c in fs.clusters(fs.files[p]['cluster'])})
    bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0];total=(fs.base+sectors*512-fs.dataat)//cb
    assert fs.dataat+len(priority)*cb<1024*16*63*512
    allclusters=list(range(2,total+2));assert set(priority)<=set(allclusters)
    order=priority+[c for c in allclusters if c not in set(priority)];mapping={c:n+2 for n,c in enumerate(order)};assert len(set(mapping.values()))==total
    def remap_entries(data):
        b=bytearray(data)
        for n in range(0,len(b),32):
            e=b[n:n+32]
            if e[0]==0:break
            if e[0]==0xe5 or e[11]==15 or e[11]&8:continue
            old=struct.unpack_from('<H',e,26)[0]
            if old:struct.pack_into('<H',b,n+26,mapping[old])
        return b
    fat=bytearray(fs.fat)
    for old,new in mapping.items():
        link=struct.unpack_from('<H',fs.fat,old*2)[0];struct.pack_into('<H',fat,new*2,mapping[link] if 2<=link<0xfff0 else link)
    with dest.open('r+b') as f:
        for old,new in mapping.items():
            raw=fs.read(fs.dataat+(old-2)*cb,cb);assert len(raw)==cb
            if old in dirs:raw=remap_entries(raw)
            f.seek(fs.dataat+(new-2)*cb);f.write(raw)
        for n in range(fs.nf):f.seek(fs.base+(fs.res+n*fs.spf)*512);f.write(fat)
        f.seek(fs.rootat);f.write(remap_entries(root))
        f.seek(450);assert f.read(1)==b'\x0e';f.seek(450);f.write(b'\x06')
    check=FAT16(dest);assert set(check.files)==set(fs.files);filehashes=[]
    for path,e in fs.files.items():
        a=fs.content(path);b=check.content(path);assert a==b,path
        # Only the first-cluster field in each short directory entry may differ.
        before=fs.read(e['dir_offset'],32);after=check.read(check.files[path]['dir_offset'],32)
        assert before[:26]==after[:26] and before[28:]==after[28:],path
        filehashes.append(dict(path=path,sha256=hashlib.sha256(a).hexdigest(),bytes=len(a)))
    assert all(max(fs.dataat+(mapping[c]-1)*cb for c in fs.clusters(fs.files[p]['cluster']))<1024*16*63*512 for p in selected if fs.files[p]['size'])
    fs.close();check.close()
    shutil.copyfile(base/'86box.cfg',case/'86box.cfg');shutil.copytree(base/'nvr',case/'nvr')
    with dest.open('rb') as f:aftersha=hashlib.file_digest(f,'sha256').hexdigest()
    report=dict(status='ALL_FILE_CONTENTS_AND_SHORT_ENTRY_METADATA_IDENTICAL',source_sha256=sha,sha256=aftersha,source=str(src),path=str(dest),priority_files=selected,priority_clusters=len(priority),priority_end=180224+len(priority)*cb,
      files_verified=len(filehashes),file_manifest=filehashes,partition_type_change='0x0e FAT16-LBA -> 0x06 FAT16 CHS; boot code bytes unchanged',cluster_permutation_bijective=True,ISO_changed=False,strict_changed=False,Windows_boot_certified=False)
    (case/'manifest.json').write_text(json.dumps(report,indent=2));print('CHS CLONE VERIFIED',len(filehashes),'files; boot end',report['priority_end'],'sha',aftersha,flush=True)
if __name__=='__main__':main()
