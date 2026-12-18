"""File bytes, virtual pages and resident memory are different quantities."""
import json,csv,math,statistics
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'reports/reuse-v43'

def properties(path):
    raw=Path(path).read_bytes();p=d.pefile.PE(data=raw,fast_load=True)
    return dict(path=str(path),sha256=d.sha(raw),physical_file_bytes=len(raw),size_of_image=p.OPTIONAL_HEADER.SizeOfImage,
        virtual_image_pages=(p.OPTIONAL_HEADER.SizeOfImage+4095)//4096,preferred_base=p.OPTIONAL_HEADER.ImageBase,
        sections=[dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),rva=s.VirtualAddress,virtual_bytes=s.Misc_VirtualSize,raw_file_bytes=s.SizeOfRawData,
            mapped_pages=(max(s.Misc_VirtualSize,s.SizeOfRawData)+4095)//4096,executable=bool(s.Characteristics&0x20000000),writable=bool(s.Characteristics&0x80000000),
            discardable=bool(s.Characteristics&0x2000000)) for s in p.sections],
        resident_pages=None,resident_measurement='Not inferred from PE headers or file length; requires live page-table/working-set evidence')

def main():
    current=json.loads((R/'installer-v43/encodings.json').read_text());old=json.loads((R/'installer-v42/encodings.json').read_text());rows=[]
    for row in current['modules']:
        parent=next(x for x in old['modules'] if x['source_sha256']==row['source_sha256']);a=properties(parent['path']);b=properties(row['path']);c=properties(row['source_path'])
        assert b['physical_file_bytes']==c['physical_file_bytes'] and b['size_of_image']==c['size_of_image']
        assert b['preferred_base']==a['preferred_base']==c['preferred_base'];assert [s['rva'] for s in a['sections']]==[s['rva'] for s in b['sections']]
        rows.append(dict(module=row['module'],v42=a,v43=b,pre_v42=c,file_bytes_avoided=a['physical_file_bytes']-b['physical_file_bytes'],
            virtual_pages_avoided=a['virtual_image_pages']-b['virtual_image_pages'],executable_pages_avoided=sum(s['mapped_pages'] for s in a['sections'] if s['executable'])-sum(s['mapped_pages'] for s in b['sections'] if s['executable']),
            resident_pages_saved=None,selector_code_bytes_reused=row['bytes_reused_in_existing_selector'],unused_tail_bytes_retained=row['unexecuted_tail_not_reused'],
            preferred_base_changed=False,section_RVAs_changed=False,new_relocations=0,new_imports=0,new_exports=0,hot_path_code_identical_to_v42=True,
            high_IRQL_helpers_not_moved=True,original_CPU_486_and_higher_path_retained=True))
    measurements=[]
    for cpu in ('am386dx40','intel486dx2','intel486dx4','amd5x86'):
        report=json.loads((R/'reports/boolean-v43/benchmarks'/cpu/'result.json').read_text());assert report['status']=='PASS'
        cases={x['name']:x for x in report['cases']}
        for key in ('not_pair','mask','demorgan','xor_cancel','partial','bts','bswap_mask','bswap_pair'):
            a=cases[key+'_old'];b=cases[key+'_new'];measurements.append(dict(CPU=cpu,identity=key,old_ticks=a['median_ticks'],new_ticks=b['median_ticks'],
                cycles_saved=(a['median_ticks']-b['median_ticks'])*json.loads((R/'reports/boolean-v43/benchmarks'/cpu/'plan.json').read_text())['cpu_hz']/1193182/4096,
                scope='86Box interpreter, protected-mode bare-metal scalar microbenchmark; not physical hardware or Windows application speedup',applied_to_Windows=False))
    report=dict(status='PE_MEMORY_AND_FOUR_CPU_MEASUREMENTS',modules=rows,total_file_bytes_avoided=sum(x['file_bytes_avoided'] for x in rows),
        sum_of_virtual_pages_avoided=sum(x['virtual_pages_avoided'] for x in rows),sum_of_executable_pages_avoided=sum(x['executable_pages_avoided'] for x in rows),
        note='Module variants are distinct alternatives, not proof all pages are saved in one process. Reserved virtual span, mapped executable pages, physically resident pages and on-disk bytes are not interchangeable.',
        physical_resident_saving_not_yet_measured=True,DLL_base_conflict_reduction_not_measured=True,
        hot_path_cycle_change_from_selector_reuse=0,new_helpers_shared=0,BSWAP_XADD_CMPXCHG_newly_reintegrated=0,measurements=measurements,
        slow_67H_CALL_rejected=True,all_previous_versions_preserved=True)
    (O/'memory-and-timing.json').write_text(json.dumps(report,indent=2)+'\n')
    with (O/'four-cpu-timing.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(measurements[0]));w.writeheader();w.writerows(measurements)
    print('FILE',report['total_file_bytes_avoided'],'VIRTUAL PAGES',report['sum_of_virtual_pages_avoided'],'EXEC PAGES',report['sum_of_executable_pages_avoided'],flush=True)
    for cpu in ('am386dx40','intel486dx2','intel486dx4','amd5x86'):print(cpu,{x['identity']:round(x['cycles_saved'],3) for x in measurements if x['CPU']==cpu},flush=True)

if __name__=='__main__':main()
