"""Stopped NT5 user trace; bounded private pagefile PTEs, no prototype guesses."""
import gzip,hashlib,json,struct,sys
from pathlib import Path
from perf_storage_v59 import OUT,R,sha,locked_read
from perf_storage_objects_v59 import Memory
from recover_windows_v57x import FAT16
from build_sfc_trace_v59 import OUT as TRACE,MAGIC,pefile

class PagedMemory(Memory):
    def __init__(self,ram,cr3,pagefile):super().__init__(ram,cr3);self.pagefile=pagefile;self.used=[]
    def read(self,va,n):
        if n<0 or va<0 or va+n>2**32:raise ValueError('Virtual bounds')
        result=bytearray()
        while n:
            pd=self.u((self.cr3&~4095)+(va>>22)*4)
            if not pd&1:raise ValueError('PDE unavailable')
            backing=self.data;kind='RAM'
            if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=self.u((pd&~4095)+((va>>12)&1023)*4)
                if pt&1:at=(pt&~4095)+(va&4095)
                elif pt&0xc01==0 and (pt>>1)&15==0 and pt>>12:
                    at=(pt&~4095)+(va&4095);backing=self.pagefile;kind='PAGEFILE0'
                else:raise ValueError('Unsupported nonpresent/prototype/transition PTE '+hex(pt))
            amount=min(n,4096-(va&4095))
            if at+amount>len(backing):raise ValueError('Backing bounds')
            result+=backing[at:at+amount];self.used.append((hex(va),kind,at,amount));va+=amount;n-=amount
        return bytes(result)

def main(label,forensic=False):
    reader=PagedMemory
    if forensic:
        from inspect_sfc_init_forensics_v59 import ForensicMemory
        reader=ForensicMemory
    cases={'perf-v59-am386-sfc-trace-r2-boot01':('am386-sfc-trace-r2','attempts/boot01'),'perf-v59-am386-sfc-trace-long':('am386-sfc-trace-long','.')};case_label,subfolder=cases[label]
    runtime=R/'reports'/label;result=json.loads((runtime/'result.json').read_text());assert result['stopped_snapshot'];ram=(runtime/'guest-ram.bin').read_bytes();case=OUT/'windows'/case_label;dest=case/subfolder;target=dest/('SFC-TRACE-FORENSIC.json' if forensic else 'SFC-TRACE.json');assert not target.exists();manifest=json.loads((TRACE/'manifest.json').read_text())
    with locked_read(case/'vm/disk.img'):
        fs=FAT16(case/'vm/disk.img')
        try:
            assert [p for p in fs.files if p.endswith('/PAGEFILE.SYS')]==['/PAGEFILE.SYS'];pagefile=fs.content('/PAGEFILE.SYS');sfc=fs.content('/WINNT.1/SYSTEM32/SFC.DLL')
        finally:fs.close()
    archive=dest/'PAGEFILE.SYS.gz'
    if not archive.exists():
        with gzip.open(archive,'xb',compresslevel=1) as f:f.write(pagefile)
    assert hashlib.sha256(gzip.decompress(archive.read_bytes())).digest()==hashlib.sha256(pagefile).digest()
    kernel=reader(ram,int(result['CR3'],16),pagefile);rows=[]
    for proc in result['processes']:
        if proc['name'].lower()!='winlogon.exe':continue
        ep=int(proc['eprocess'],16);assert kernel.d(ep+0x9c)==proc['pid'];cr3=kernel.d(ep+0x18);mem=reader(ram,cr3,pagefile);peb=kernel.d(ep+0x1b0);ldr=mem.d(peb+12);head=ldr+12;at=mem.d(head);seen=set();previous=head
        while at!=head:
            assert at not in seen and len(seen)<128 and mem.d(at+4)==previous;seen.add(at)
            name=mem.name(at+0x2c);base=mem.d(at+0x18);size=mem.d(at+0x20)
            if name.lower()=='sfc.dll':
                assert size==0x60000;log=base+manifest['log_RVA']
                try:
                    assert mem.read(log,16)==MAGIC;header=mem.read(log,192)
                except ValueError as e:
                    rows.append(dict(PID=proc['pid'],base=hex(base),SizeOfImage=size,count=None,records=[],unavailable=[dict(header=str(e))],backing_reads=mem.used));break
                lock,count,drops,full=struct.unpack_from('<4I',header,16);assert count<=manifest['record_capacity'];row=dict(PID=proc['pid'],EPROCESS=hex(ep),CR3=hex(cr3),PEB=hex(peb),LDR_entry=hex(at),base=hex(base),SizeOfImage=size,lock=lock,count=count,dropped=drops,handle_table_full=full,records=[],unavailable=[])
                for n in range(count):
                    try:
                        raw=mem.read(log+4096+n*512,512);seq,ident,pid,tid,status,caller,argc=struct.unpack_from('<7I',raw);assert seq==n+1 and pid==proc['pid'] and argc<=11;site=next(s for s in manifest['sites'] if s['id']==ident and base+s['rva']+5==caller);length,copied=struct.unpack_from('<2I',raw,72);assert copied<=400 and copied%2==0 and copied<=length
                        row['records'].append(dict(sequence=seq,api=site['api'],PID=pid,TID=tid,NTSTATUS=hex(status),caller_RVA=hex(caller-base-5),arguments=list(struct.unpack_from('<'+'I'*argc,raw,28)),path=raw[80:80+copied].decode('utf-16le'),SHA256=hashlib.sha256(raw).hexdigest()))
                    except (ValueError,AssertionError,StopIteration,struct.error) as e:row['unavailable'].append(dict(sequence=n+1,error=str(e)))
                row['backing_reads']=mem.used;rows.append(row);break
            previous=at;at=mem.d(at)
    report=dict(status='STOPPED_PRIVATE_SFC_CALL_TRACE',RAM_SHA256=sha(runtime/'guest-ram.bin'),PAGEFILE_SHA256=hashlib.sha256(pagefile).hexdigest(),PAGEFILE_gzip_SHA256=sha(archive),SFC_disk_SHA256=hashlib.sha256(sfc).hexdigest(),trace_manifest_SHA256=sha(TRACE/'manifest.json'),trace_tests_SHA256=sha(TRACE/'tests.json'),processes=rows,scope='NT5 non-PAE, single pagefile index0, present page directories, bounded nonprototype/nontransition software PTEs. LDR list and PID cross-checked; trace caller addresses bound to the private manifest. Prototype image pages are not reconstructed from disk. Private instrumentation changes timing and layout; it does not prove the uninstrumented writer without reproduction/correlation.',protection_disabled=False)
    if forensic:
        report.update(status='DIAGNOSTIC_TRANSITION_TRACE_NOT_CERTIFIED',scope='Bounded frozen transition PFN view. Marker, sequence, PID and actual relocated caller RVAs cross-checked; PFN ownership not independently certified. Retains the separate strict result. Absence of writes cannot exonerate a process; open/close records do not attribute a replacement.',certified=False)
    target.write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='processes'},indent=2));print('TRACED',[(p['PID'],p['base'],p['count'],len(p['records'])) for p in rows])

if __name__=='__main__':main(sys.argv[1],'--transition-forensic' in sys.argv[2:])
