"""Frozen structural thread/stack evidence; no guessed wait reason or unwind."""
import json,struct
from perf_storage_v59 import R,sha
from owned_transition_v60 import OwnedMemory
def main():
    label='perf-v60-native-aligned';rt=R/'reports'/label;res=json.loads((rt/'result.json').read_text());ram=(rt/'guest-ram.bin').read_bytes();pf=(R/'reports/performance-v59/windows/v60-native-aligned/PAGEFILE.raw').read_bytes();cr3=int(res['CR3'],16);k=OwnedMemory(ram,cr3,pf,cr3);p=next(p for p in res['processes'] if p['name']=='B43PROBE.EXE');ep=int(p['eprocess'],16);mem=OwnedMemory(ram,k.d(ep+0x18),pf,cr3,eprocess=ep);head=ep+0x50;at=k.d(head);seen=set();rows=[]
    while at!=head:
        assert at not in seen and len(seen)<128;seen.add(at);th=at-0x1a4;assert k.read(th,1)==b'\x06' and k.d(th+0x44)==ep;assert k.d(k.d(at)+4)==at
        top=k.d(th+0x18);sp=k.d(th+0x28);row=dict(KTHREAD=hex(th),state_byte_2D=k.read(th+0x2d,1)[0],stack_top=hex(top),kernel_stack=hex(sp));rows.append(row)
        try:
            assert 0<top-sp<=0x10000;n=(top-sp)//4*4;words=struct.unpack('<'+'I'*(n//4),mem.read(sp,n));row['kernel_stack_words']=[hex(x) for x in words];row['kernel_code_pointer_candidates']=[hex(x) for x in words if 0x80400000<=x<0x80800000];row['user_pointer_candidates']=[hex(x) for x in words if 0x70000000<=x<0x80000000]
        except (ValueError,AssertionError) as e:row['unavailable']=str(e)
        at=k.d(at)
    out=R/'reports/performance-v60/probe-thread-structure.json';assert not out.exists();out.write_text(json.dumps(dict(RAM_SHA256=sha(rt/'guest-ram.bin'),process=p,threads=rows,scope='NT5 historical structural offsets, dispatcher type, owning KPROCESS and reciprocal list validated. Stack values are pointer candidates, not certified call frames; state bytes do not identify the reason or duration of a wait. No timeout classified as functional failure.'),indent=2));print([(r['KTHREAD'],r['state_byte_2D'],r.get('unavailable'),r.get('kernel_code_pointer_candidates')) for r in rows])
if __name__=='__main__':main()
