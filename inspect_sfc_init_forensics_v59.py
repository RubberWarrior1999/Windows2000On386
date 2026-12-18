"""Diagnostic transition-page view; never an attestation reader or certificate."""
import gzip,hashlib,json,struct
from perf_storage_v59 import R,OUT,sha
from decode_sfc_trace_pagefile_v59 import PagedMemory

class ForensicMemory(PagedMemory):
    def read(self,va,n):
        if n<0 or va<0 or va+n>2**32:raise ValueError('Virtual bounds')
        result=bytearray()
        while n:
            amount=min(n,4096-(va&4095));pd=self.u((self.cr3&~4095)+(va>>22)*4)
            if not pd&1 or pd&128:raise ValueError('Present ordinary PDE required')
            pa=(pd&~4095)+((va>>12)&1023)*4;pt=self.u(pa)
            if pt&0xc01==0x800:
                at=(pt&~4095)+(va&4095)
                if at+amount>len(self.data):raise ValueError('Transition PFN outside capture')
                result+=self.data[at:at+amount]
                self.used.append(dict(VA=hex(va),PTE_PA=hex(pa),PTE=hex(pt),physical=hex(at),size=amount,kind='TRANSITION_FORENSIC_NOT_CERTIFIED'))
            else:result+=super().read(va,amount)
            va+=amount;n-=amount
        return bytes(result)

def examine(label,runtime,archive):
    result=json.loads((runtime/'result.json').read_text());assert result['stopped_snapshot'];ram=(runtime/'guest-ram.bin').read_bytes();pf=gzip.decompress(archive.read_bytes());kernel=ForensicMemory(ram,int(result['CR3'],16),pf)
    proc=next(p for p in result['processes'] if p['name'].lower()=='winlogon.exe');ep=int(proc['eprocess'],16);assert kernel.d(ep+0x9c)==proc['pid'];mem=ForensicMemory(ram,kernel.d(ep+0x18),pf);head=mem.d(kernel.d(ep+0x1b0)+12)+12;at=mem.d(head);seen=set();base=None
    while at!=head:
        assert at not in seen and len(seen)<128;seen.add(at)
        if mem.name(at+0x2c).lower()=='sfc.dll':base=mem.d(at+0x18);break
        at=mem.d(at)
    assert base is not None
    globals={}
    for off in [0xd0d4,0x10a50,0x10a64,0x101d4,0x101d8,0x10ec8,0x101e4,0x10a60,0xf90c]:
        try:globals[hex(off)]=hex(mem.d(base+off))
        except ValueError as e:globals[hex(off)]=str(e)
    return dict(label=label,RAM_SHA256=sha(runtime/'guest-ram.bin'),PAGEFILE_SHA256=hashlib.sha256(pf).hexdigest(),PID=proc['pid'],base=hex(base),globals=globals,reads=mem.used,certified=False)

def main():
    target=OUT/'persistence/initialization-forensics.json';assert not target.exists()
    cases=[examine('original_long',R/'reports/perf-v59-am386-combined-resume',OUT/'windows/am386-combined-resume/captured-PAGEFILE.SYS.gz'),examine('trace_short',R/'reports/perf-v59-am386-sfc-trace-r2-boot01',OUT/'windows/am386-sfc-trace-r2/attempts/boot01/PAGEFILE.SYS.gz')]
    long=OUT/'windows/am386-sfc-trace-long/PAGEFILE.SYS.gz'
    if long.exists():cases.append(examine('trace_long',R/'reports/perf-v59-am386-sfc-trace-long',long))
    report=dict(status='DIAGNOSTIC_ONLY_TRANSITION_PFN_VIEW',cases=cases,scope='Frozen coherent captures and bounded physical frames. Transition interpretation follows the earlier NT5 stack-forensic reader, but PFN database ownership is not independently certified. Does not change the strict page reader; cannot certify SFC activation or absence of a writer. Compare conditional values only.',production_promoted=False)
    target.write_text(json.dumps(report,indent=2));print(json.dumps([dict(label=c['label'],base=c['base'],globals=c['globals']) for c in cases],indent=2))

if __name__=='__main__':main()
