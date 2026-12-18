"""New arithmetic USE16/USE32 windows, full-register/required-flag SMT gate."""
import argparse,hashlib
from dxt_v65 import *
import dxt_timing_v64 as T
from contracts_v61 import execute
from diagnostic_costs_v57 import profiles
from timing_protocol_v64 import balanced_comparison
FAMILIES=[('mask8','and eax,255;cmp eax,ebx','movzx eax,al;cmp eax,ebx'),('mask16','and eax,65535;cmp eax,ebx','movzx eax,ax;cmp eax,ebx'),('scale2','mov eax,ecx;shl eax,1;cmp eax,ebx','lea eax,[ecx+ecx];cmp eax,ebx'),('partial-scale2','mov ax,cx;add ax,cx;cmp ax,bx','lea ax,[ecx+ecx];cmp ax,bx'),('cancel-affine','mov eax,esi;add eax,ecx;sub eax,ecx;cmp eax,ebx','mov eax,esi;cmp eax,ebx'),('zero-partial','xor eax,eax;mov al,cl;cmp eax,ebx','movzx eax,cl;cmp eax,ebx')]
def config():T.OUT=O;T.BENCH=O/'timing';T.put=save;T.symbolic=lambda raw,mode,z,cs:execute(raw,z,cs,mode)
def build():
    config();cases=[]
    for mode in (16,32):
        for name,old,new in FAMILIES:
            old=T.asm(old,mode).hex();new=T.asm(new,mode).hex()
            for u in (1,2):
                for control in (False,True):cases.append(dict(family=name,old=old,new=old if control else new,mode=mode,unroll=u,alignment=0,reset='all_iteration',tail_fixed=False,capture_iteration=False,control=control,factor='math_v65'))
    T.cases=lambda kind:cases;T.build('math65')
def analyze():
    rows=[];runs=[]
    for batch in read(O/'timing/math65-batches.json'):
        m=read(O/'timing'/batch/'manifest.json')
        for cpu in profiles():
            file=R/f'reports/dxt-v64-{batch}-{cpu["name"]}-r1/result.json';d=read(file);assert d['benchmark_marker']=='0x64d00d64' and len(d['records'])==len(m['records']) and d['invisible'] and d['private_desktop_never_activated']
            expected={'am386-dx40':'0x308','intel-dx2-66':'0x433','intel-dx4-100':'0x483','amd-am5x86-133':'0x4e0','amd-am5x86-160':'0x4e0'};assert d['reset_EDX_signature']==expected[cpu['name']]
            rom=next((O/'timing'/batch/cpu['name']/'roms/machines').glob('*/*.bin'));raw=rom.read_bytes();assert hashlib.sha256(raw[:65536]).hexdigest()==m['rom_sha256'];assert len(raw)==65536 or raw[:65536]==raw[65536:]
            runs.append(dict(path=str(file),sha256=sha(file),ROM_sha256=sha(rom),manifest_sha256=sha(O/'timing'/batch/'manifest.json')))
            for ci,case in enumerate(m['cases']):
                samples=d['records'][16*ci:16*ci+16];assert len({tuple(s['state']) for s in samples})==1
                assert all(s['state'][7]==0x7f000 and s['observed_CS']==(24 if case['mode']==16 else 32) and 0<s['ticks']<60000 for s in samples)
                rows.append(dict(case,CPU=cpu['name'],old_bytes=len(case['old'])//2,new_bytes=len(case['new'])//2,ticks=[s['ticks'] for s in samples],**balanced_comparison(samples,cpu['speed'],1024)))
    save('timing/math-results.json',dict(rows=rows,runs=runs,comparisons=len(rows),records=len(rows)*16,provenance='86Box5.2 private ROM; synthetic arithmetic families. Final CMP kills arithmetic flags; no Windows or hardware claim',integration_certificate=None))
    print('USE16 math comparisons',len(rows))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run','analyze']);p.add_argument('--batch');p.add_argument('--cpu');a=p.parse_args();config()
    if a.action=='run':
        from storage_v65 import monitor,compress
        status=monitor()
        if status['free_bytes']<35*2**30 or status['session_logical_bytes']+(64<<20)>5_000_000_000:raise RuntimeError('Storage policy: defer ROM capture; continue low-storage mathematics')
        T.run(a.batch,a.cpu,'r1');compress()
    elif a.action=='build':build()
    else:analyze()
