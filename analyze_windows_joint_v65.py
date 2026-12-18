"""Strictly framed joint counters; partial/inconsistent logs remain partial."""
import re,hashlib
from dxt_v65 import *
from prepare_movzx_windows_v47 import FAT16
def main():
    meta=read(O/'Windows/instrumentation.json');historical=read(V64/'consumers/matrix.json');old={r['consumer_RVA'] for r in historical['rows'] if r['observed_site']};outputs=[]
    for name in ('log-stopped.json','guest-log-r2.json'):
        path=O/'Windows'/name
        if not path.exists():continue
        saved=read(path);text=saved.get('text',saved.get('log')) or '';rows=[];snapshots=[];last=[0]*110;decreased=False
        for line in text.splitlines():
            if re.fullmatch(r'(BEFORE|SNAPSHOT|AFTER)( 0x[0-9a-fA-F]{8}){110}',line):
                values=[int(x,16) for x in line.split()[1:]]
                if any(a<b for a,b in zip(values,last)):decreased=True
                snapshots.append(values);last=values
        for site in meta['sites']:
            n=site['index']
            for route,offset in [('recognized',0),('fallback',1)]:rows.append(dict(consumer_RVA=site['RVA'],index=n,route=route,count=last[2*n+offset],context='Private COM registry class lifecycle, partial snapshots' if 'COMPLETE' not in text else 'Private COM registry class lifecycle',calls_per_second=None,representative=False,full_workload_completed='COMPLETE' in text,domain='Instrumented original 151-byte helper; not applicability certificate for 142/128'))
        seen={r['consumer_RVA'] for r in rows if r['count']};outputs.append(dict(source=str(path),source_sha256=sha(path),valid_snapshots=len(snapshots),all_counts_monotonic=not decreased,completed='COMPLETE' in text,rows=rows,consumers_observed=len(seen),new_vs_historical=sorted(seen-old),recognized=sum(last[::2]),fallback=sum(last[1::2]),counter_origin='Distinct helper body per site and route; not marginal inference',qualification='PARTIAL_INSTRUMENTED_OBSERVATIONS; loaded bytes and complete workload validation remain separate',integration_certificate=None))
    fs=FAT16(R/'reports/performance-v59/windows/v62-native-resume/vm/disk.img')
    try:
        key='/DOCUME~1/ALLUSE~1.1/DOCUME~1/DRWATSON/DRWTSN32.LOG';raw=fs.content(key) if key in fs.files else b'';original_hash=hashlib.sha256(raw).hexdigest()
    finally:fs.close()
    watson=read(O/'Windows/watson.json') if (O/'Windows/watson.json').exists() else {}
    save('Windows/joint-analysis.json',dict(runs=outputs,historical_Watson_sha256=original_hash,stopped_Watson_identical_to_source=original_hash==watson.get('sha256'),unobserved_is_not_dead=True,new_142_or_128_Windows_validation=False))
    print('Joint directed observations',[(r['consumers_observed'],len(r['new_vs_historical']),r['recognized'],r['completed']) for r in outputs])
if __name__=='__main__':main()
