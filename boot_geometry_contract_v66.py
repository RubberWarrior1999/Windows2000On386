"""Allocation-aware boot evidence: identical payload hashes are insufficient."""
import struct
from v66_common import *
from fat_owners_v66 import AuditFAT

def translated_lba(lba,bpb_heads,bios_heads,spt):
    cylinder,rest=divmod(lba,bpb_heads*spt);head,sector=divmod(rest,spt)
    return (cylinder*bios_heads+head)*spt+sector

def main():
    firmware=read(O/'boot/XTIDE-primary-high/result.json');assert firmware['boot_drive80_access_confirmed']
    words=firmware['raw']['words'];cx=words[3];heads=(words[4]>>8)+1;spt=cx&63;cylinders=1+(cx>>8)+((cx&192)<<2)
    assert (heads,spt)==(128,63);files=['/NTLDR','/NTDETECT.COM','/BOOT.INI','/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL'];rows=[]
    for name,delta in [('protected-master',None),('v65-original',O/'boot/private-v65.delta.gz'),('v66-post-native-reboot',O/'boot/private-native-COM-r2-post-reboot.delta.gz')]:
        fs=AuditFAT(MASTER if delta is None else None,delta)
        try:
            for file in files:
                e=fs.files[file];chain=fs.clusters(e['cluster']);extents=[dict(first_LBA=(fs.dataat+(c-2)*fs.spc*fs.bps)//512,sectors=fs.spc) for c in chain];highest=max(x['first_LBA']+x['sectors']-1 for x in extents);lba=extents[0]['first_LBA'];rows.append(dict(state=name,file=file,payload_SHA256=hashlib.sha256(fs.content(file)).hexdigest(),first_LBA=lba,highest_cluster_sector=highest,legacy_1024_16_63_accessible=highest<1024*16*63,XTIDE_128_heads_CHS_accessible=highest<cylinders*heads*spt,wrong_16_head_BPB_first_sector_actual_LBA=translated_lba(lba,16,heads,spt),matched_128_head_BPB_first_sector_actual_LBA=translated_lba(lba,heads,heads,spt),allocation_chain=chain))
        finally:fs.close()
    regressions=[]
    for path in ['/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/NTOSKRNL.EXE']:
        original=next(r for r in rows if r['state']=='protected-master' and r['file']==path);later=next(r for r in rows if r['state']=='v66-post-native-reboot' and r['file']==path)
        assert original['payload_SHA256']==later['payload_SHA256'] and original['legacy_1024_16_63_accessible'] and not later['legacy_1024_16_63_accessible'] and later['XTIDE_128_heads_CHS_accessible']
        regressions.append(dict(file=path,payload_equal=True,legacy_boot_access_changed=True,decision='Reject payload-only boot certificate; require firmware+allocation+BPB'))
    ntldr=next(r for r in rows if r['state']=='v66-post-native-reboot' and r['file']=='/NTLDR');assert ntldr['wrong_16_head_BPB_first_sector_actual_LBA']!=ntldr['first_LBA'] and ntldr['matched_128_head_BPB_first_sector_actual_LBA']==ntldr['first_LBA']
    save('boot/allocation-aware-contract.json',dict(firmware=dict(heads=heads,spt=spt,cylinders=cylinders,CHS_capacity_sectors=cylinders*heads*spt),rows=rows,regressions=regressions,boot_sector_disassembly='7D69 div word ptr[bp+1A]; encoded CHS consumed by INT13 AH02; exact high sector was independently read by actual BIOS',scope='Listed core files and exact archived states; no inferred full boot-driver coverage or clean restart',all_payloads_compared_from_immutable_archives=True))
    decision('boot','partial',['boot/allocation-aware-contract.json','boot/XTIDE-primary-high/result.json','boot/XTIDE-BPB/change.json','boot/private-native-COM-r2-post-reboot.delta.json'],['Native startup/shutdown/restart evidence still being collected'],'Complete native lifecycle before declaring repaired')
    decision('COM','partial',['Windows/COM-R3-complete/analysis.json','Windows/COM-R4/build.json'],['R3 complete49 consumers,392recognized; R4 per-object qualification not yet executed'],'Execute R4 behind native lifecycle controller')
    decision('arithmetic','partial',['arithmetic/365-PIT-results.json','arithmetic/100-PIT-results.json','arithmetic/100-public-API-differential.json'],['MSVCRT requires missing RtlGetNtVersionNumbers on Windows2000 host','NTDLL Windows-native component validation not yet executed'],'Execute existing native Time fixture with source-bound private alias')
    print('Allocation-aware regressions PASS; core boot paths fit XTIDE CHS',flush=True)

if __name__=='__main__':main()
