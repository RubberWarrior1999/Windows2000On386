"""Read frozen guest snapshots; distinguish disk, selected code and helper bodies."""
import argparse,hashlib,json,struct
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import R,O
from portable_arithmetic_proofs_v56 import dependency

def inspect(label):
    folder=R/'reports'/label;boot=json.loads((folder/'result.json').read_text());out=OUT/'runtime';out.mkdir(exist_ok=True)
    if not boot.get('kernel_present'):
        result=dict(status='NO_WINDOWS_KERNEL_CAPTURED',label=label,VGA_activation_certified=False);(out/(label+'.json')).write_text(json.dumps(result));return result
    ram=(folder/'guest-ram.bin').read_bytes();cr3=int(boot['CR3'],16);u=lambda at:struct.unpack_from('<I',ram,at)[0]
    def translate(va):
        pd=u((cr3&~4095)+(va>>22)*4);assert pd&1,'PDE not present'
        if pd&128:return (pd&0xffc00000)+(va&0x3fffff),pd,pd
        pt=u((pd&~4095)+((va>>12)&1023)*4);assert pt&1,'PTE not present'
        return (pt&~4095)+(va&4095),pd,pt
    def read(va,n):
        result=bytearray()
        while n:
            at,_,_=translate(va);amount=min(n,4096-(va&4095));chunk=ram[at:at+amount];assert len(chunk)==amount;result+=chunk;va+=amount;n-=amount
        return bytes(result)
    m=json.loads((O/'engquery/manifest.json').read_text());code=bytes.fromhex(m['stub_hex']);candidates=[];cursor=0
    while True:
        hit=ram.find(code,cursor)
        if hit<0:break
        cursor=hit+1;state=hit-32;values=list(struct.unpack_from('<4I',ram,state))
        if values[:2]!=[1,1] or values[2] not in [3,4,5,6]:continue
        page=state&~4095;low=state&4095
        for d in range(512,1024):
            pd=u((cr3&~4095)+d*4)
            if not pd&1 or pd&128:continue
            for t in range(1024):
                if u((pd&~4095)+t*4)&0xfffff001!=page|1:continue
                stateva=(d<<22)+(t<<12)+low;base=stateva-m['state_RVA']
                try:
                    assert read(base,2)==b'MZ' and read(base+m['stub_RVA'],len(code))==code
                    target=int.from_bytes(read(base+m['query_IAT_RVA'],4),'little');assert read(target,9).hex()=='558bec83ec388b4508'
                    graphics=json.loads((R/'installer-v41/graphics.json').read_text());row=next(x for x in graphics['modules'] if x['module']=='vga.dll');flags=read(base+0x15b00,13);sites=[]
                    for n,p in enumerate(row['selected']):
                        size=p.get('patch_size',p['window_size']);actual=read(base+p['rva'],size);original=bytes.fromhex(p['window_bytes'])[:size]
                        expected=b'\xe9'+struct.pack('<I',(p['thunk_rva']-p['rva']-5)&0xffffffff)+b'\x90'*(size-5)
                        sites.append(dict(RVA=p['rva'],flag=flags[n],actual=actual.hex(),expected=expected.hex() if values[2]==3 else original.hex(),matches=actual==(expected if values[2]==3 else original)))
                    _,pd,pt=translate(stateva)
                    candidates.append(dict(base=hex(base),state=values,IAT=hex(target),supervisor_only=not bool(pd&pt&4),flags=flags.hex(),sites=sites,all_thirteen_match=len(sites)==13 and all(s['matches'] for s in sites)))
                except (AssertionError,ValueError,struct.error):continue
    inventory=json.loads((OUT/'atomics/inventory-and-contracts.json').read_text());kernel=int(boot['kernel_base'],16);sites=[]
    for row in inventory['sites']:
        record=dict(row)
        try:
            raw=read(kernel+row['site_RVA'],row['window_size']);flag=read(kernel+row['flag_RVA'],1)[0]
            record.update(effective_hex=raw.hex(),runtime_flag=flag,effective_state='SELECTED' if raw.hex()==row['expected_selected'] else 'ORIGINAL' if raw.hex()==row['original'] else 'OTHER_REQUIRES_ANALYSIS')
            body=read(kernel+row['helper_RVA'],row['helper_bytes']);record['runtime_helper_hash_matches']=hashlib.sha256(body).hexdigest()==row['helper_sha256'];record['helper_active']=record['effective_state']=='SELECTED'
        except (AssertionError,struct.error):record['effective_state']='NOT_PRESENT_OR_UNREADABLE'
        sites.append(record)
    result=dict(status='FROZEN_RUNTIME_INVENTORY' if boot.get('stopped_snapshot') else 'LIVE_SNAPSHOT_REQUIRES_FROZEN_CONFIRMATION',label=label,guest_RAM_sha256=hashlib.sha256(ram).hexdigest(),VGA=candidates,
      kernel_sites=sites,kernel_selected=sum(s.get('effective_state')=='SELECTED' for s in sites),kernel_native=sum(s.get('effective_state')=='ORIGINAL' for s in sites),
      newly_loaded_snapshot_available=False,certified_assignable_bytes=0,dynamic_execution_frequencies_measured=False,production_promoted=False)
    (out/(label+'.json')).write_text(json.dumps(result,indent=2));print(label,result['status'],'VGA',[(x['state'],x['all_thirteen_match']) for x in candidates],'kernel selected/native',result['kernel_selected'],result['kernel_native']);return result
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');inspect(ap.parse_args().label)
