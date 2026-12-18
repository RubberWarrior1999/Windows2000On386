import json
from perf_storage_v59 import R
OUT=R/'reports/performance-v62'
def main():
    producers=[]
    for p in (OUT/'active-synthesis').glob('*.json'):
        for s in json.loads(p.read_text())['sites']:
            if not s['unconditional']:continue
            best=max(s['unconditional'],key=lambda a:a['bytes_saved'])
            producers.append(dict(module=s['module'],SHA256=s['image_SHA256'],RVA=s['RVA'],window_bytes=len(bytes.fromhex(s['original'])),potential=best['bytes_saved'],certified=0,assigned=0,reused=0))
    k=json.loads((OUT/'pilots/audit.json').read_text())['pilots'][1];producers.append(dict(module=k['module'],SHA256=k['SHA256'],RVA=k['RVA'],window_bytes=18,potential=3,certified=0,assigned=0,reused=0))
    keys=[(p['SHA256'],p['RVA']) for p in producers];assert len(set(keys))==len(keys)
    for n,a in enumerate(producers):
        for b in producers[n+1:]:
            if a['SHA256']==b['SHA256']:assert a['RVA']+a['window_bytes']<=b['RVA'] or b['RVA']+b['window_bytes']<=a['RVA']
    report=dict(new_source_bound_producers=producers,new_potential=sum(p['potential'] for p in producers),carried_potential=24,arithmetic_bookkeeping_total=24+sum(p['potential'] for p in producers),certified=0,assigned=0,reused=0,file_size_reduction=0,system_memory_reduction=0,exact_length_rewrites_recover_zero=True,scope='Separate nonoverlapping windows within each exact image. No global contiguous capacity, no certificate transfer, no addition of compact and equal-window alternatives for the same producer. HAL INIT producers require a matching lifetime consumer.')
    (OUT/'space-ledger.json').write_text(json.dumps(report,indent=2));print('NEW POTENTIAL',report['new_potential'],'CERTIFIED 0')
if __name__=='__main__':main()
