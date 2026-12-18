"""All payloads and boot registry deltas through immutable disk overlays."""
import collections,struct,time
from v66_common import *
from fat_owners_v66 import AuditFAT
from build_v21_input_storage import registry_snapshot
from inspect_setup_registry import Hive

def hashes(fs):
    rows={}
    for name,entry in fs.files.items():
        remaining=entry['size'];h=hashlib.sha256();count=0
        for c in fs.clusters(entry['cluster']):
            take=min(remaining,fs.spc*fs.bps)
            if take:raw=fs.read(fs.dataat+(c-2)*fs.spc*fs.bps,take);h.update(raw);remaining-=len(raw);count+=len(raw)
        rows[name]=dict(SHA256=h.hexdigest(),read_bytes=count,declared_bytes=entry['size'],short=remaining!=0)
    return rows

def selected(h):
    rows={}
    for path in ['Select','ControlSet001\\Control\\Nls\\CodePage','ControlSet001\\Control\\Nls\\Language','ControlSet001\\Control\\Session Manager','ControlSet001\\Control\\Session Manager\\Memory Management','ControlSet001\\Control\\SystemStartOptions']:
        try:rows[path]={k:dict(type=v['type'],value=v['value']) for k,v in h.values(h.key(path)).items()}
        except (KeyError,StopIteration,AssertionError,struct.error) as e:rows[path]=dict(error=type(e).__name__)
    return rows

def main():
    storage(extra=80<<20);a=AuditFAT(MASTER);b=AuditFAT(delta=O/'boot/private-v65.delta.gz')
    try:
        ha=hashes(a);print('Master file hashes',len(ha),flush=True);hb=hashes(b);print('Private file hashes',len(hb),flush=True)
        changed=[dict(path=n,master=ha[n],private=hb[n]) for n in sorted(ha.keys()&hb.keys()) if ha[n]!=hb[n]];added=[dict(path=n,**hb[n]) for n in sorted(hb.keys()-ha.keys())];missing=sorted(ha.keys()-hb.keys())
        save('boot/all-file-payload-differences.json',dict(base_SHA256=EXPECTED,private_delta='boot/private-v65.delta.gz',master_files=len(ha),private_files=len(hb),changed=changed,added=added,missing=missing,unchanged=len(ha.keys()&hb.keys())-len(changed),note='Includes payload length/short-chain status; no write or live-disk read'))
        for name,fs in [('master',a),('private-v65',b)]:
            raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT');h=Hive(raw)
            try:keys,values=registry_snapshot(raw);registry=dict(status='PASS',keys=keys,values=values)
            except (AssertionError,KeyError,StopIteration,struct.error) as e:registry=dict(status='FAIL',error=type(e).__name__+':'+str(e))
            record=dict(hive_SHA256=hashlib.sha256(raw).hexdigest(),selected_boot_values=selected(h),tree_status=registry['status'],tree_error=registry.get('error'))
            if name=='master':baseline=registry;master_record=record
            else:
                if registry['status']==baseline['status']=='PASS':
                    av=baseline['values'];bv=registry['values'];record['added_keys']=sorted(registry['keys']-baseline['keys']);record['missing_keys']=sorted(baseline['keys']-registry['keys']);record['changed_value_hashes']=[dict(key=k[0],name=k[1],master=av.get(k),private=bv.get(k)) for k in sorted(av.keys()|bv.keys()) if av.get(k)!=bv.get(k)]
                save('boot/registry-ALT-comparison.json',dict(master=master_record,private=record))
        print('Changed',len(changed),'added',len(added),'missing',len(missing),flush=True)
        print([r['path'] for r in changed],flush=True)
    finally:a.close();b.close()

if __name__=='__main__':main()
