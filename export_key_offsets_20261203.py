"""Map key original/new instructions to real file offsets with byte guards."""
import csv,json
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'documentation/maintenance-20261203'

def main():
    rows=[]
    def add(revision,module,source,digest,rva,before,after='',target=None,new_rva=None,status='LAB_ONLY'):
        assert d.sha(Path(source).read_bytes())==digest
        p=d.pefile.PE(str(source),fast_load=True);old=bytes.fromhex(before)
        assert p.get_data(rva,len(old))==old
        offset=p.get_offset_from_rva(rva);assert Path(source).read_bytes()[offset:offset+len(old)]==old
        new_offset='';new_sha=''
        if target:
            q=d.pefile.PE(str(target),fast_load=True);blob=bytes.fromhex(after)
            assert q.get_data(new_rva,len(blob))==blob
            new_offset=hex(q.get_offset_from_rva(new_rva));new_sha=d.sha(Path(target).read_bytes())
        rows.append(dict(revision=revision,module=module,source=str(source),source_sha256=digest,rva=hex(rva),file_offset=hex(offset),
            original_hex='0x'+before,new_hex='0x'+after if after else '',new_rva=hex(new_rva) if new_rva is not None else '',
            new_file_offset=new_offset,target_sha256=new_sha,status=status,verified_source_hash_and_bytes=True))
    validation=json.loads((R/'reports/boolean-validation-v45/validation.json').read_text())
    for p in validation['proposals']:
        add('45-proposal-'+str(p['id']),p['module'],p['source'],p['source_sha256'],p['rva'],p['old_bytes'],p['proposed_bytes'],status='PROPOSED_NOT_INTEGRATED')
    m=json.loads((R/'installer-v47/movzx.json').read_text())
    add('47','msvcrt.dll',m['source'],m['source_sha256'],0x4119,'668bca','0fb7ca',status='RUNTIME_SELECTED_FAMILY3_UP_ORIGINAL_ON_DISK_ISO_NOT_BUILT')
    m=json.loads((R/'reports/maxperf-v54/component.json').read_text())
    for p in m['instructions']:
        add('54','msvcrt.dll',m['source'],m['source_sha256'],p['old_rva'],p['old'],p['bytes'],Path(m['path']),p['new_rva'])
    for rva in [0x4117,0x4146]:add('54','msvcrt.dll',m['source'],m['source_sha256'],rva,'33c9',status='DELETED_IN_LAB_COMPACT_COMPONENT')
    with (O/'key-offsets.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    print('KEY_OFFSETS_VERIFIED',len(rows),flush=True)

if __name__=='__main__':main()
