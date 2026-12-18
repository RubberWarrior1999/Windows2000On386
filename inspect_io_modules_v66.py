"""Identify loaded modules in existing frozen evidence; no VM or new capture."""
import gzip,hashlib,json,struct
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT
from perf_storage_objects_v59 import Memory


def main():
    case=OUT/'io-diagnostic/run02';records=[]
    for n in (1,2):
        receipt=json.loads((case/f'checkpoint-{n:02d}.json').read_text());source=case/f'checkpoint-{n:02d}-RAM.gz'
        ram=gzip.decompress(source.read_bytes());assert hashlib.sha256(ram).hexdigest()==receipt['RAM_SHA256']
        mem=Memory(ram,int(receipt['system']['CR3'],16));base=int(receipt['system']['kernel_base'],16);head=base+0x815c0
        anchor=b'\x8b\x35'+struct.pack('<I',head)+b'\x81\xfe'+struct.pack('<I',head)
        assert mem.read(base+0xcf920,12)==anchor
        entry=mem.d(head);previous=head;seen=set();modules=[]
        while entry!=head:
            assert entry not in seen and len(seen)<256 and mem.d(entry+4)==previous;seen.add(entry)
            modules.append(dict(name=mem.name(entry+0x2c),base=mem.d(entry+0x18),size=mem.d(entry+0x20)))
            previous=entry;entry=mem.d(entry)
        assert mem.d(head+4)==previous
        sites=[]
        for pc in (0xfee3d9bf,0xfee3d992):
            owner=next((m for m in modules if m['base']<=pc<m['base']+m['size']),None)
            try:raw=mem.read(pc-8,32).hex()
            except ValueError:raw=None
            sites.append(dict(PC=pc,owner=owner,bytes_around_site=raw))
        records.append(dict(checkpoint=n,RAM_archive_SHA256=sha(source),modules=modules,illegal_instruction_sites=sites,
            PIT_loaded=any('v63pit' in m['name'].lower() for m in modules),phase=receipt['phase']['values'][1]))
    (case/'loaded-module-comparison.json').write_text(json.dumps(records,indent=2))
    print(json.dumps([{k:v for k,v in x.items() if k!='modules'} for x in records],indent=2))


if __name__=='__main__':main()
