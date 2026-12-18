"""Audit reads/copies of the 36 measured original windows, not just helpers."""
import collections,importlib.util,json,re,sys,time,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
from helper_closure_v59 import OUT,put
def main():
    source=R.parent/'superopt-shared-ssa-v58/reference_closure.py';frozen=OUT/'source/reference_closure_producer_frozen.py';frozen.parent.mkdir(exist_ok=True)
    if not frozen.exists():frozen.write_bytes(source.read_bytes())
    spec=importlib.util.spec_from_file_location('producer_reference_frozen',frozen);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    sys.path.insert(0,str(R.parent/'server2003-global-scheduler-v28r2'));from host_resources import Host
    sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'));from fair_resources import FairHost
    host=FairHost(Host(R.parent/'superopt-host-resources-v27.sqlite',8,4096));pefile=dependency('pefile');cs=dependency('capstone');groups=collections.defaultdict(list)
    for w in read(O/'synthesis.json')['windows']:groups[w['source_sha256']].append(w)
    certs={c['disk_sha256']:c for c in read(O/'runtime-inventory.json')['results'] if c['contract']['CPU']=='am386-dx40'};results=[]
    try:
        for identity,windows in groups.items():
            cached=OUT/'producer-reads'/(identity+'.json')
            if cached.exists():results.append(read(cached));continue
            raw=Path(windows[0]['binary']).read_bytes();assert sha(raw)==identity;pe=pefile.PE(data=raw,fast_load=True)
            if identity in certs:
                cert=certs[identity];states={n:zlib.decompress((Path(cert['snapshots'])/(n+'.zlib')).read_bytes()) for n in ['loaded','effective']}
                for n,b in states.items():assert sha(b)==cert[n+'_image_sha256']
                base=cert['contract']['load_base'];scope='v58 component loaded/effective snapshots'
            else:states={'disk_virtual_mapping':pe.get_memory_mapped_image()};base=pe.OPTIONAL_HEADER.ImageBase;scope='Preferred-base disk mapping only; no runtime execution asserted'
            regions=[dict(id=identity+':'+hex(w['rva']),start=w['rva'],end=w['rva']+w['bytes']) for w in windows];analysis={};lease=None
            try:
                while lease is None:
                    lease=host.acquire(1,256)
                    if lease is None:time.sleep(.5)
                for state,body in states.items():
                    a=module.scan_pe(pe,body,base,regions,[w['rva'] for w in windows],cs,budget=60000)
                    # Correct a conservative discovery false positive in the
                    # frozen v0 scanner: MOVSX / scalar SSE MOVSD aren't MOVS.
                    bad=set()
                    for op in a['string_operations']:
                        t=op['assembly'].split();mn=t[1] if t[0] in ['rep','repe','repne'] else t[0]
                        if mn not in ['movsb','movsw','movsd','lodsb','lodsw','lodsd','cmpsb','cmpsw','cmpsd'] or re.search(r'\bxmm\d+\b',op['assembly']):bad.add(op['rva'])
                    a['string_operations']=[v for v in a['string_operations'] if v['rva'] not in bad];a['references']=[v for v in a['references'] if not(v['type']=='copy_source_possible' and v['source_rva'] in bad)]
                    analysis[state]=a
            finally:
                if lease:host.release(lease)
            result=dict(project='windows2000',image_sha256=identity,module=windows[0]['module'],regions=regions,scope=scope,analysis=analysis,frozen_scanner_sha256=sha(frozen.read_bytes()),driver_sha256=sha(Path(__file__).read_bytes()),read_copy_closure_certified=False,integration_approved=False)
            put('producer-reads/'+identity+'.json',result);results.append(result);print('PRODUCER READS',windows[0]['module'],len(windows),'windows',flush=True)
    finally:host.close()
    put('producer-read-inventory.json',dict(images=results,windows=sum(len(r['regions']) for r in results),all_entries_reads_copies_closed=False,certified_space=0,foreign_offsets_used=False))
if __name__=='__main__':main()
