"""Compare source-bound SFC initialization globals, not a protection certificate."""
import gzip,hashlib,json,sys
from perf_storage_v59 import R,OUT,sha
from decode_sfc_trace_pagefile_v59 import PagedMemory
from build_sfc_trace_v59 import SOURCE,pefile

def main():
    source=pefile.PE(str(SOURCE));target=OUT/'persistence/initialization-comparison.json'
    if '--final' in sys.argv:target=OUT/'persistence/initialization-comparison-final.json'
    assert not target.exists()
    cases=[('original_long',R/'reports/perf-v59-am386-combined-resume',OUT/'windows/am386-combined-resume/captured-PAGEFILE.SYS.gz'),('trace_short',R/'reports/perf-v59-am386-sfc-trace-r2-boot01',OUT/'windows/am386-sfc-trace-r2/attempts/boot01/PAGEFILE.SYS.gz')];rows=[]
    if '--final' in sys.argv:
        cases += [('trace_long',R/'reports/perf-v59-am386-sfc-trace-long',OUT/'windows/am386-sfc-trace-long/PAGEFILE.SYS.gz'),('source_aligned_boot03',R/'reports/perf-v59-am386-source-aligned-boot03',OUT/'windows/am386-source-aligned-reboots/boot03/PAGEFILE.SYS.gz')]
    offsets=[0xd0d4,0x10a50,0x10a64,0x101dc,0x101d4,0x10ec8,0x101f4,0x10a48,0x101d8,0x10a60,0xf6bc,0x10ed8,0x10ed0,0x101e4,0xf90c]
    for label,runtime,archive in cases:
        result=json.loads((runtime/'result.json').read_text());assert result['stopped_snapshot'];ram=(runtime/'guest-ram.bin').read_bytes();pf=gzip.decompress(archive.read_bytes());kernel=PagedMemory(ram,int(result['CR3'],16),pf);proc=next(p for p in result['processes'] if p['name'].lower()=='winlogon.exe');row=dict(label=label,RAM_SHA256=sha(runtime/'guest-ram.bin'),PAGEFILE_SHA256=hashlib.sha256(pf).hexdigest(),PID=proc['pid'])
        try:
            ep=int(proc['eprocess'],16);mem=PagedMemory(ram,kernel.d(ep+0x18),pf);head=mem.d(kernel.d(ep+0x1b0)+12)+12;at=mem.d(head);seen=set()
            while at!=head:
                assert at not in seen and len(seen)<128;seen.add(at)
                if mem.name(at+0x2c).lower()=='sfc.dll':
                    base=mem.d(at+0x18);row.update(base=hex(base),SizeOfImage=mem.d(at+0x20),globals=[])
                    for offset in offsets:
                        item=dict(RVA=hex(offset))
                        try:item['value']=hex(mem.d(base+offset))
                        except ValueError as e:item['unavailable']=str(e)
                        row['globals'].append(item)
                    break
                at=mem.d(at)
        except ValueError as e:row['module_walk_unavailable']=str(e)
        rows.append(row)
    references=dict(initializer_ordinal=1,initializer_RVA='0x68f2',shutdown_ordinal=2,shutdown_RVA='0x6804',initializer_first_entry_guard='0xd0d4',initialization_state='0x10a50',source_SHA256=sha(SOURCE))
    report=dict(status='COMPARATIVE_INITIALIZATION_EVIDENCE_ONLY',references=references,cases=rows,scope='Exact-source global RVAs and validated Winlogon module-list bases. Handle values are process-specific; equal flags do not prove watcher threads are progressing, trust decisions remain identical, or protection of every file is active.')
    target.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main()
