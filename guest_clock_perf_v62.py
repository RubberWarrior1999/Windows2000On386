"""Frozen clock evidence, with exact KERNEL32 accessor bytes as layout source."""
import datetime,json,struct
from perf_storage_v59 import R,OUT as STORE,sha
from owned_transition_v60 import OwnedMemory
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v62'
def main():
    source=OUT/'active/kernel32.dll';assert sha(source)=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6';pe=dependency('pefile').PE(str(source));symbol=next(s for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'GetSystemTimeAsFileTime');expected=pe.get_data(symbol.address,31);assert expected.hex()=='a11800fe7f8b151400fe7f3b051c00fe7f75ed8b4c24048911894104c20400'
    rows=[]
    for label in ['v62-native-resume','v62-component-pilot','v62-pilots-r2','v62-pilots-r3','v62-pilots-r4','v62-pilots-r5','v62-pilots-r6']:
        rt=R/'reports'/('perf-'+label);case=STORE/'windows'/label
        if not(rt/'result.json').exists():continue
        result=json.loads((rt/'result.json').read_text());assert result['stopped_snapshot'];ram=(rt/'guest-ram.bin').read_bytes();pf=(case/'PAGEFILE.raw').read_bytes();cr3=int(result['CR3'],16);k=OwnedMemory(ram,cr3,pf,cr3);row=dict(label=label,RAM_SHA256=sha(rt/'guest-ram.bin'),accessor_source_SHA256=sha(source),accessor_RVA=symbol.address,accessor_bytes=expected.hex(),observed_harness_seconds=result['elapsed_seconds']);rows.append(row)
        try:
            proc=next(p for p in result['processes'] if p['name'].lower()=='winlogon.exe');ep=int(proc['eprocess'],16);assert k.d(ep+0x9c)==proc['pid'];mem=OwnedMemory(ram,k.d(ep+0x18),pf,cr3,eprocess=ep);low,hi1,hi2=struct.unpack('<III',mem.read(0x7ffe0014,12));assert hi1==hi2;value=(hi1<<32)|low;row['SystemTime_FILETIME']=value;guest=datetime.datetime(1601,1,1,tzinfo=datetime.timezone.utc)+datetime.timedelta(microseconds=value//10);row['guest_UTC']=guest.isoformat();host=datetime.datetime.fromtimestamp((rt/'result.json').stat().st_mtime,datetime.timezone.utc);row['host_result_file_mtime_UTC']=host.isoformat();row['guest_minus_host_file_mtime_seconds']=(guest-host).total_seconds();row['ownership_reads']=[x for x in mem.used if isinstance(x,dict)]
        except (ValueError,AssertionError,OverflowError,StopIteration) as exc:row['unavailable']=str(exc)
    (OUT/'guest-clock.json').write_text(json.dumps(dict(rows=rows,scope='Single frozen UTC samples with high-word agreement and PFN-qualified reader. Source accessor is exact-file bound; no instruction frequencies, clock rate or SFC causal inference from these samples.'),indent=2));print([(r['label'],r.get('guest_UTC'),r.get('unavailable')) for r in rows])
if __name__=='__main__':main()
