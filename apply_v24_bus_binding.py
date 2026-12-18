"""Apply the verified four-value PCI binding, with bounded disk rollback data."""
from pathlib import Path
import sys, json, hashlib, math, struct
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
from prepare_resumed_v18 import stopped,replace_existing
from build_v21_input_storage import registry_snapshot
label=sys.argv[1] if len(sys.argv)>1 else 'v24-bus-binding-20261014T0351Z'
assert label.replace('-','').isalnum() and label.startswith('v24-')
STAGE=ROOT/'installer-v21'/label
OUT=ROOT/'reports'/label
DISK=ROOT/'vm/windows2000-386-v24/windows2000-v24-2gb.img'
PATH='/WINNT.1/SYSTEM32/CONFIG/SYSTEM'
def digest(b): return hashlib.sha256(b).hexdigest()
def merge(ranges):
    result=[]
    for a,b in sorted(ranges):
        if result and a<=result[-1][1]:result[-1]=(result[-1][0],max(b,result[-1][1]))
        else:result.append((a,b))
    return result
def outside_hash(ranges):
    h=hashlib.sha256();pos=0
    with DISK.open('rb') as f:
        for a,b in ranges+[(DISK.stat().st_size,DISK.stat().st_size)]:
            f.seek(pos);left=a-pos
            while left:
                block=f.read(min(left,1024*1024));assert block
                h.update(block);left-=len(block)
            pos=b
    return h.hexdigest()
stopped();OUT.mkdir(exist_ok=False)
old=(STAGE/'SYSTEM.before').read_bytes();new=(STAGE/'SYSTEM.patched').read_bytes()
plan=json.loads((STAGE/'plan.json').read_text())
assert digest(old)==plan['source_system_sha256']
oldkeys,oldvalues=registry_snapshot(old);newkeys,newvalues=registry_snapshot(new)
allowed={(x['key'].lower(),x['name'].lower()) for x in plan['changes']}
assert {k:v for k,v in oldvalues.items() if k not in allowed}=={k:v for k,v in newvalues.items() if k not in allowed}
assert oldkeys<=newkeys
assert newkeys-oldkeys=={x['key'].lower() for x in plan['changes']}
check=Hive(new)
for x in plan['changes']:
    v=check.values(check.key(x['key']))[x['name']]
    assert v['value']==x['value'] and v['type']==x['type']
checksum=0
for i in range(0,0x1fc,4):checksum^=struct.unpack_from('<I',new,i)[0]
checksum=1 if checksum==0 else 0xfffffffe if checksum==0xffffffff else checksum
assert checksum==struct.unpack_from('<I',new,0x1fc)[0]
fs=FAT16(DISK)
assert fs.content(PATH)==old
entry=fs.files[PATH];cb=fs.spc*fs.bps;clusters=fs.clusters(entry['cluster'])
extra=max(0,math.ceil(len(new)/cb)-len(clusters))
free=[c for c in range(2,len(fs.fat)//2) if struct.unpack_from('<H',fs.fat,c*2)[0]==0][:extra]
assert len(free)==extra
ranges=[(fs.dataat+(c-2)*cb,fs.dataat+(c-1)*cb) for c in clusters+free]
ranges += [(fs.base+(fs.res+i*fs.spf)*fs.bps,fs.base+(fs.res+i*fs.spf)*fs.bps+len(fs.fat)) for i in range(fs.nf)]
ranges.append((entry['dir_offset'],entry['dir_offset']+32))
ranges=merge(ranges)
backup=[]
for i,(a,b) in enumerate(ranges):
    name=f'rollback-{i:03}.bin';(OUT/name).write_bytes(fs.read(a,b-a))
    backup.append({'offset':a,'length':b-a,'file':name})
fs.close()
(OUT/'rollback.json').write_text(json.dumps({'disk':str(DISK),'ranges':backup},indent=2)+'\n')
unchanged_before=outside_hash(ranges)
stopped();actual,change=replace_existing(DISK,PATH,new)
assert all(any(a<=x and y<=b for a,b in ranges) for x,y in actual)
assert outside_hash(ranges)==unchanged_before
report={'disk':str(DISK),'stage':str(STAGE),'changes':plan['changes'],'system':change,
        'unrelated_registry_values_unchanged':True,'existing_registry_keys_preserved':True,
        'hive_checksum_verified':True,'disk_bytes_outside_rollback_ranges_unchanged':True,
        'outside_ranges_sha256':unchanged_before,'source_v23_untouched':True,
        'live_boot_result':'pending'}
(OUT/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
