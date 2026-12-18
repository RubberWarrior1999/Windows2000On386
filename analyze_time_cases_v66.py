"""Qualified per-case results and conservative Windows timing conclusions."""
import argparse,gzip,re,statistics
from v66_common import *
from fat_paths_v66 import FATPaths
from analyze_native_batch_v66 import check_time,HEX

def timing(result):
    rows=result['perf'];old=[r['milliseconds'] for r in rows if r['variant']==0];new=[r['milliseconds'] for r in rows if r['variant']==1];controls=result.get('perf_controls',[]);blocks=[]
    for start in (0,4):
        part=rows[start:start+4]
        if len(part)==4 and sum(r['variant']==0 for r in part)==2:blocks.append(statistics.mean(r['milliseconds'] for r in part if r['variant']==0)-statistics.mean(r['milliseconds'] for r in part if r['variant']==1))
    drift=abs(controls[1]['milliseconds']-controls[0]['milliseconds']) if len(controls)==2 else None
    return dict(old_ms=old,new_ms=new,original_mean_ms=statistics.mean(old) if old else None,new_mean_ms=statistics.mean(new) if new else None,balanced_block_savings_ms=blocks,AA_drift_ms=drift,positive_both_blocks=len(blocks)==2 and all(x>0 for x in blocks),passes_two_block_AA_screen=bool(len(blocks)==2 and drift is not None and all(x>drift for x in blocks)),robust_Windows_speedup_established=False,small_sample_limitation='Only two balanced blocks; AA drift is a screening control, not a hardware/system performance certificate',GetTickCount_resolution_not_independently_calibrated=True,CPU_cycles_not_derived_from_Windows_ms=True)

def main():
    p=argparse.ArgumentParser();p.add_argument('--revision',choices=['r2','r3','r4'],required=True);a=p.parse_args();revision=a.revision;label='v66-native-Time-'+revision;folder=O/('Windows/native-Time-'+revision);assert read(R/'reports'/label/'host-close.json')['process_exited'];prefix={'r2':'BX67','r3':'BX68','r4':'BX69'}[revision];paths=['/RTL66R2.TXT','/RTL66N2.TXT','/RTL66S2.TXT'] if revision=='r2' else ['/RTL66'+revision.upper()+'.TXT'];fs=FATPaths(PRIVATE)
    try:
        controller=fs.content('/'+prefix+'CTL.TXT').decode('ascii');metadata=read(folder/'build.json');image=hashlib.sha256(fs.content('/WINNT.1/TEMP/NT66.DLL')).hexdigest();exe=hashlib.sha256(fs.content('/WINNT.1/TEMP/RTL66'+revision.upper()+'.EXE')).hexdigest();identity=image==metadata['source_image_SHA256'] and exe==metadata['executable_SHA256'];cases=[]
        for path in paths:
            raw=fs.content(path,max_bytes=1<<20);text=raw.decode('ascii');digest=hashlib.sha256(raw).hexdigest();destination=folder/(path[1:]+'.'+digest+'.gz');destination.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(destination.read_bytes())==raw;result=check_time(text)
            labelcase='RTL66R2-SERIAL' if path=='/RTL66S2.TXT' else 'RTL66R2-NOTIFY' if path=='/RTL66N2.TXT' else 'RTL66'+revision.upper()+'.EXE';match=re.search(r'CHILD_EXIT '+re.escape(labelcase)+' ('+HEX+')',controller);exitcode=int(match.group(1),16) if match else None
            threads=[tuple(int(x,16) for x in row) for row in re.findall(r'THREAD_RESULT variant ('+HEX+') index ('+HEX+') wait ('+HEX+') exit ('+HEX+') completed ('+HEX+') failures ('+HEX+')',text)];thread_ok=len(threads)==8 and set((v,i) for v,i,*_ in threads)=={(v,i) for v in (0,1) for i in range(4)} and all(wait==code==failures==0 and completed==512 for v,i,wait,code,completed,failures in threads)
            result.update(log_SHA256=digest,log_archive=str(destination),log_bytes=len(raw),case=path,process_exit=exitcode,closed_file_identities_match=identity,thread_records=threads,all8threads_joined_512calls_zero_failures=thread_ok,timing=timing(result),qualified_component_test=bool(result['passed'] and exitcode==0 and identity and thread_ok));cases.append(result)
        after=parse_lifecycle=read(O/'Windows/native-COM'/f'{label}-post-run-disk.json')
    finally:fs.close()
    save('Windows/native-Time-'+revision+'/native-results.json',dict(revision=revision,source_OS='Server2003',host_OS='Windows2000',CPU_model='Am386DX40,86Box5.2',cases=cases,controller_log=controller,lifecycle=after,native_false_negative_regressions=['R1 interpreted valid WAIT_ALL3 as failure','R2 clearedTF on wrapper trap before source-module entry'],Server2003_OS_deployment_admitted=False,reusable_bytes_certified=0));print([(r['case'],r['qualified_component_test'],r['checks'],r['timing']) for r in cases],flush=True)

if __name__=='__main__':main()
