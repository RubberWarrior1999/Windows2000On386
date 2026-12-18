"""Frozen source-bound trace decoder, present/software/PFN-owned transition pages."""
import argparse,gzip,hashlib,json,struct
from perf_storage_v59 import R,OUT as OLD,sha
from owned_transition_v60 import OwnedMemory
from build_sfc_trace_v59 import MAGIC

def main():
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--ntdll',action='store_true');ap.add_argument('--native-sfc',action='store_true');ap.add_argument('--suffix',default='');a=ap.parse_args();assert not(a.ntdll and a.native_sfc);assert all(c.isalnum() or c=='-' for c in a.suffix);rt=R/'reports'/a.label;result=json.loads((rt/'result.json').read_text());assert result['stopped_snapshot'];ram=(rt/'guest-ram.bin').read_bytes();cr3=int(result['CR3'],16)
    if a.label=='perf-v59-am386-sfc-trace-long':pf=gzip.decompress((OLD/'windows/am386-sfc-trace-long/PAGEFILE.SYS.gz').read_bytes())
    else:pf=(OLD/'windows'/a.label.removeprefix('perf-')/'PAGEFILE.raw').read_bytes()
    trace=OLD/('persistence/ntdll-trace-staged' if a.ntdll else 'persistence/sfc-trace-r2');manifest=json.loads((trace/'manifest.json').read_text());k=OwnedMemory(ram,cr3,pf,cr3);rows=[]
    for p in result['processes']:
        if not a.ntdll and p['name'].lower()!='winlogon.exe':continue
        row=dict(process=p,records=[],unavailable=[]);rows.append(row)
        try:
            ep=int(p['eprocess'],16);assert k.d(ep+0x9c)==p['pid'];mem=OwnedMemory(ram,k.d(ep+0x18),pf,cr3,eprocess=ep);head=mem.d(k.d(ep+0x1b0)+12)+12;at=mem.d(head);seen=set();previous=head;modules=[]
            while at!=head:
                assert at not in seen and len(seen)<128 and mem.d(at+4)==previous;seen.add(at);modules.append(dict(name=mem.name(at+0x2c),base=mem.d(at+0x18),size=mem.d(at+0x20)));previous=at;at=mem.d(at)
            if p['name'].lower()=='winlogon.exe':
                try:
                    sfc=next(m for m in modules if m['name'].lower()=='sfc.dll');row['SFC_state']={hex(off):hex(mem.d(sfc['base']+off)) for off in [0xd0d4,0x10a50,0x10a64,0x101d4,0x101d8,0xf90c]}
                except (ValueError,StopIteration) as e:row['SFC_state_unavailable']=str(e)
            if a.native_sfc:
                row['ownership_reads']=[x for x in mem.used if isinstance(x,dict)];continue
            module=next(m for m in modules if m['name'].lower()==('ntdll.dll' if a.ntdll else 'sfc.dll'));base=module['base'];log=base+manifest['log_RVA'];assert mem.read(log,16)==MAGIC;lock,count,drops,full=struct.unpack('<4I',mem.read(log+16,16));assert count<=512;row.update(module=module,count=count,lock=lock,drops=drops,full=full)
            for n in range(count):
                raw=mem.read(log+4096+n*512,512);seq,ident,pid,tid,status,caller,argc=struct.unpack_from('<7I',raw);assert seq==n+1 and pid==p['pid'];site=next(s for s in manifest['sites'] if s['id']==ident);assert argc==site['argc'];length,copied=struct.unpack_from('<2I',raw,72);assert copied<=400 and copied%2==0 and copied<=length
                owner=next((m for m in modules if m['base']<=caller<m['base']+m['size']),None)
                if not a.ntdll:assert any(s['id']==ident and base+s['rva']+5==caller for s in manifest['sites'])
                row['records'].append(dict(sequence=seq,api=site['api'],PID=pid,TID=tid,status=hex(status),caller=hex(caller),caller_module=owner,arguments=list(struct.unpack_from('<'+'I'*argc,raw,28)),path=raw[80:80+copied].decode('utf-16le'),record_SHA256=hashlib.sha256(raw).hexdigest()))
            if not a.ntdll:row['initialization_state']=hex(mem.d(base+0x10a50))
            row['ownership_reads']=[x for x in mem.used if isinstance(x,dict)];row['backing_reads']=mem.used
        except (ValueError,AssertionError,StopIteration,struct.error) as e:row['unavailable'].append(type(e).__name__+': '+str(e))
    dest=R/'reports/performance-v60'/('owned-'+a.label+('-'+a.suffix if a.suffix else '')+'.json');assert not dest.exists();report=dict(status='EXACT_NT5_PFN_REVERSE_CHAIN_TRACE',RAM_SHA256=sha(rt/'guest-ram.bin'),PAGEFILE_SHA256=hashlib.sha256(pf).hexdigest(),trace_manifest_SHA256=sha(trace/'manifest.json'),reader_SHA256=sha(R/'owned_transition_v60.py'),decoder_SHA256=sha(__file__),rows=rows,scope='Frozen coherent snapshot; each transition data PFN reverses to its PTE, its page-table PFN reverses to PDE and owning CR3; directory PFN points to EPROCESS. Other PFN layouts, aliases and prototypes rejected. Native tracing coverage and path/handle limits remain; successful opens do not identify a replacement.',integration=False);dest.write_text(json.dumps(report,indent=2));print([(r['process']['name'],r.get('count'),len(r['records']),r['unavailable']) for r in rows])

if __name__=='__main__':main()
