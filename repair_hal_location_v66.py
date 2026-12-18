"""Restore boot reachability without changing HAL bytes or protections."""
import struct,math,shutil
from v66_common import *
from fat_owners_v66 import AuditFAT,audit,Overlay
import disk_delta_v66 as Delta

def main():
    storage(extra=32<<20);folder=O/'Windows/native-COM';(folder/'harness-r1.py').write_bytes((R/'native_runtime_v66.py').read_bytes());(folder/'controller-r1.c').write_bytes((R/'native_com_controller_v66.c').read_bytes())
    Delta.archive('private-native-COM-r1-failed')
    fs=AuditFAT(PRIVATE);base=AuditFAT(MASTER)
    try:
        before=audit(fs);assert not before['overlaps'];path='/WINNT.1/SYSTEM32/HAL.DLL';entry=fs.files[path];payload=fs.content(path);assert payload==base.content(path);oldchain=fs.clusters(entry['cluster']);desired=base.clusters(base.files[path]['cluster']);cb=fs.bps*fs.spc;needed=math.ceil(len(payload)/cb)
        owners={c:p for p,e in fs.files.items() if p!=path for c in fs.clusters(e['cluster'])}
        for row in fs.directories:
            for c in row['chain']:owners[c]='DIRECTORY:'+row['path']
        free=lambda c:struct.unpack_from('<H',fs.fat,c*2)[0]==0 and c not in owners
        if len(desired)==needed and all(free(c) for c in desired):newchain=desired
        else:
            first=next(c for c in range(2,8000-needed) if all(free(n) for n in range(c,c+needed)));newchain=list(range(first,first+needed))
        sectors=lambda chain:[(fs.dataat+(c-2)*cb)//512+n for c in chain for n in range(fs.spc)]
        old_lba=sectors(oldchain);new_lba=sectors(newchain);BIOS_capacity=1024*16*63;assert max(old_lba)>=BIOS_capacity and max(new_lba)<BIOS_capacity
        fat=bytearray(fs.fat)
        for i,c in enumerate(newchain):struct.pack_into('<H',fat,c*2,newchain[i+1] if i+1<len(newchain) else 0xffff)
        for c in oldchain:assert c not in owners;struct.pack_into('<H',fat,c*2,0)
        other_chains={p:fs.clusters(e['cluster']) for p,e in fs.files.items() if p!=path};padded=payload.ljust(needed*cb,b'\0');ranges=[]
        with PRIVATE.open('r+b') as disk:
            for i,c in enumerate(newchain):at=fs.dataat+(c-2)*cb;disk.seek(at);disk.write(padded[i*cb:(i+1)*cb]);ranges.append([at,at+cb])
            for copy in range(fs.nf):
                for c in oldchain+newchain:at=fs.base+(fs.res+copy*fs.spf)*fs.bps+c*2;disk.seek(at);disk.write(fat[c*2:c*2+2]);ranges.append([at,at+2])
            disk.seek(entry['dir_offset']+26);disk.write(struct.pack('<H',newchain[0]));ranges.append([entry['dir_offset']+26,entry['dir_offset']+28]);disk.flush();os.fsync(disk.fileno())
        # Record the native SetupAPI evidence; do not attribute the relocation
        # to protection software based on the unchanged payload hash alone.
        setup=fs.content('/WINNT.1/SETUPAPI.LOG').decode('cp1252',errors='replace');lines=setup.splitlines();contexts=[]
        for i,line in enumerate(lines):
            if 'hal.dll' in line.lower():contexts.append(dict(line=i,context=lines[max(0,i-4):i+5]))
        save('boot/HAL-location-repair.json',dict(path=path,payload_SHA256=hashlib.sha256(payload).hexdigest(),payload_bytes=len(payload),old_chain=oldchain,new_chain=newchain,old_max_LBA=max(old_lba),new_max_LBA=max(new_lba),BIOS_CHS_capacity_sectors=BIOS_capacity,EDD_supported=False,old_location_outside_BIOS=True,new_location_inside_BIOS=True,directory_offset=entry['dir_offset'],only_FAT_allocation_and_first_cluster_changed=True,write_ranges=ranges,SetupAPI_HAL_contexts=contexts,relocation_actor_not_assumed=True,master_modified=False,prior_state='boot/private-native-COM-r1-failed.delta.gz'))
    finally:fs.close();base.close()
    check=AuditFAT(PRIVATE)
    try:
        assert check.content(path)==payload;assert all(check.clusters(check.files[p]['cluster'])==chain for p,chain in other_chains.items());assert not audit(check)['overlaps'];assert check.read(check.base+(check.res+check.spf)*check.bps,len(check.fat))==check.fat
    finally:check.close()
    print('HAL relocated, unchanged SHA256:',hashlib.sha256(payload).hexdigest(),'clusters',oldchain,'->',newchain,flush=True)

if __name__=='__main__':main()
