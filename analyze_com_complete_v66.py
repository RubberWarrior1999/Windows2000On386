"""Review completed existing R3 without overstating its lifecycle contract."""
import re,gzip
from v66_common import *
from prepare_movzx_windows_v47 import FAT16

def main():
    folder=O/'Windows/COM-R3-complete';folder.mkdir(exist_ok=False)
    fs=FAT16(PRIVATE)
    try:
        raw=fs.content('/DX66COM1.TXT');controller=fs.content('/DX66CTL.TXT');dll=fs.content('/WINNT.1/SYSTEM32/DXT65.DLL');exe=fs.content('/WINNT.1/SYSTEM32/B66COM.EXE')
    finally:fs.close()
    assert hashlib.sha256(dll).hexdigest()==sha(V65/'Windows/DXT65.DLL')
    assert hashlib.sha256(exe).hexdigest()==sha(V65/'Windows/B43R3.EXE')
    (folder/'DX66COM1.TXT.gz').write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress((folder/'DX66COM1.TXT.gz').read_bytes())==raw
    text=raw.decode('ascii');assert all(n in (9,10,13) or 32<=n<=126 for n in raw)
    (folder/'controller.txt').write_bytes(controller)
    meta=read(V65/'Windows/instrumentation.json');previous=read(V65/'Windows/joint-analysis.json');historical=read(V64/'consumers/matrix.json')
    old={r['consumer_RVA'] for r in historical['rows'] if r['observed_site']}
    for run in previous['runs']:old.update(r['consumer_RVA'] for r in run['rows'] if r['count'])
    last=[0]*110;snapshots=0;bad=False
    for line in text.splitlines():
        if re.fullmatch(r'(BEFORE|SNAPSHOT|AFTER)( 0x[0-9a-fA-F]{8}){110}',line):
            values=[int(x,16) for x in line.split()[1:]];bad|=any(a<b for a,b in zip(values,last));last=values;snapshots+=1
    rows=[dict(consumer_RVA=s['RVA'],index=s['index'],recognized=last[2*s['index']],fallback=last[2*s['index']+1]) for s in meta['sites']]
    seen={r['consumer_RVA'] for r in rows if r['recognized'] or r['fallback']}
    result=dict(log_SHA256=hashlib.sha256(raw).hexdigest(),log_bytes=len(raw),ASCII_valid=True,valid_snapshots=snapshots,monotonic=not bad,COMPLETE='\r\nCOMPLETE\r\n' in text,loaded_binding_pass='BINDING_PASS\r\n' in text,DLL_SHA256=hashlib.sha256(dll).hexdigest(),exe_SHA256=hashlib.sha256(exe).hexdigest(),child_exit_zero=b'CHILD_EXIT 0x00000000' in controller,previous_union_count=len(old),observed_consumers=len(seen),new_consumers=sorted(seen-old),combined_union_count=len(seen|old),recognized=sum(last[::2]),fallback=sum(last[1::2]),rows=rows,representative_system_frequency=False,qualification='COMPLETE_INSTRUMENTED_R3; earlier per-object QI results and IUnknown identity not fully logged; requires R4 before qualified lifecycle admission',debug_or_142_128_certificate=False)
    save('Windows/COM-R3-complete/analysis.json',result)
    print({k:v for k,v in result.items() if k!='rows'},flush=True);print(text[-1800:],flush=True)

if __name__=='__main__':main()
