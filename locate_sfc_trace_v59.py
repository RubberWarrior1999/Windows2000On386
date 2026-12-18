"""Resolve trace buffers through process page tables, including rebased SFC."""
import json,re,struct,sys
from pathlib import Path
from build_sfc_trace_v59 import OUT as TRACE,MAGIC,pefile
from perf_storage_v59 import OUT,sha
from perf_storage_objects_v59 import Memory

def main(folder):
    result=json.loads((folder/'result.json').read_text());assert result['stopped_snapshot'];ram=(folder/'guest-ram.bin').read_bytes();manifest=json.loads((TRACE/'manifest.json').read_text());kernel=Memory(ram,int(result['CR3'],16));source=pefile.PE(str(TRACE/'sfc.dll'));matches=[m.start() for m in re.finditer(re.escape(MAGIC),ram) if m.start()%4096==0];rows=[]
    for process in result['processes']:
        if process['name'].lower()!='winlogon.exe':continue
        ep=int(process['eprocess'],16);cr3=kernel.d(ep+0x18);mem=Memory(ram,cr3)
        for directory in range(512):
            pde=mem.u((cr3&~4095)+4*directory)
            if not pde&1 or pde&128:continue
            for index in range(1024):
                pte=mem.u((pde&~4095)+4*index)
                if not pte&1 or pte&~4095 not in matches:continue
                va=(directory<<22)+(index<<12);base=va-manifest['log_RVA'];row=dict(pid=process['pid'],process_CR3=hex(cr3),log_VA=hex(va),base=hex(base),header_physical=hex(pte&~4095))
                try:
                    assert mem.read(base,2)==b'MZ';assert mem.read(base+manifest['logger_RVA'],64)==source.get_data(manifest['logger_RVA'],64)
                    row['code_identity']=True;header=mem.read(va,192);lock,count,drops,full=struct.unpack_from('<4I',header,16);assert count<=manifest['record_capacity'];row.update(lock=lock,count=count,dropped=drops,handle_table_full=full,records=[],unavailable=[])
                    for n in range(count):
                        try:
                            raw=mem.read(va+4096+512*n,512);seq,ident,pid,tid,status,caller,argc=struct.unpack_from('<7I',raw);assert seq==n+1 and pid==process['pid'] and argc<=11;site=next(s for s in manifest['sites'] if s['id']==ident and base+s['rva']+5==caller);length,copied=struct.unpack_from('<2I',raw,72);assert copied<=400 and copied%2==0 and copied<=length
                            row['records'].append(dict(sequence=seq,api=site['api'],PID=pid,TID=tid,NTSTATUS=hex(status),caller_RVA=hex(caller-base-5),arguments=list(struct.unpack_from('<'+'I'*argc,raw,28)),path=raw[80:80+copied].decode('utf-16le'),SHA256=__import__('hashlib').sha256(raw).hexdigest()))
                        except (ValueError,AssertionError,StopIteration,struct.error) as e:row['unavailable'].append(dict(sequence=n+1,error=str(e)))
                except (ValueError,AssertionError,struct.error) as e:row['unavailable']=str(e)
                rows.append(row)
    report=dict(RAM_SHA256=sha(folder/'guest-ram.bin'),physical_marker_pages=matches,process_mapped_buffers=rows,unmapped_markers_are_not_process_evidence=True)
    (folder/'SFC-trace-decoded.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main(Path(sys.argv[1]))
