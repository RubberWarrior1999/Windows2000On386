"""Recover structurally valid classic EVT records from preserved memory only."""
import gzip,hashlib,json
from perf_storage_v59 import R,OUT,sha
from investigate_kernel_drift_v59 import events

def main():
    case=OUT/'windows/am386-combined-resume';target=OUT/'persistence/events-in-memory.json';assert not target.exists();sources=[('frozen_RAM',(R/'reports/perf-v59-am386-combined-resume/guest-ram.bin').read_bytes()),('captured_PAGEFILE',gzip.decompress((case/'captured-PAGEFILE.SYS.gz').read_bytes()))]
    for p in case.glob('*-*.EVT'):sources.append((p.name,p.read_bytes()))
    result=[];serialized=set()
    for name,data in sources:
        rows=events(data)
        for row in rows:
            row['record_SHA256']=hashlib.sha256(data[row['offset']:row['offset']+row['length']]).hexdigest()
            if name.endswith('.EVT'):serialized.add(row['record_SHA256'])
        result.append(dict(source=name,SHA256=hashlib.sha256(data).hexdigest(),records=rows))
    for source in result:
        for row in source['records']:row['also_seen_in_preserved_EVT']=row['record_SHA256'] in serialized
    unique={r['record_SHA256']:dict(r,source=s['source']) for s in result for r in s['records'] if s['source'] in ['frozen_RAM','captured_PAGEFILE'] and not r['also_seen_in_preserved_EVT']}
    report=dict(status='STRUCTURAL_EVENT_RECOVERY_ONLY',sources=result,memory_records_not_in_EVT=list(unique.values()),scope='Requires LfLe signature, bounded record length, matching trailing length and decodable source/insertion strings. Memory copies are not necessarily new events or proof of a successful disk write; absence does not exclude WFP activity. No pages were inferred or modified.')
    target.write_text(json.dumps(report,indent=2));print(json.dumps(dict(records_by_source={s['source']:len(s['records']) for s in result},memory_records_not_in_EVT=list(unique.values())),indent=2))

if __name__=='__main__':main()
