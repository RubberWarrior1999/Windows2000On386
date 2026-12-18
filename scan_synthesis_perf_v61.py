"""Checkpointed corpus scanner; register runs across whole basic blocks."""
import argparse,collections,json,time
from pathlib import Path
from synth_x86_perf_v61 import OUT,R,s,search
from perf_storage_v59 import sha
from portable_division_audit_v57 import graphs
ALLOWED={'mov','movzx','movsx','lea','add','sub','inc','dec','neg','and','or','xor','not','shl','sal','shr','sar','rol','ror','imul','cmp','test','xchg','nop'}

def scan(row,window_cap=40):
    path=Path(row['path']);assert sha(path)==row['sha256'];gs,raw=graphs(path);sites=[];stats=collections.Counter();begin=time.monotonic()
    runs=[]
    for graph in gs:
        if graph['mode']!=32:continue
        for address,block in graph['blocks'].items():
            run=[]
            for i in block+[None]:
                supported=i is not None and i.mnemonic in ALLOWED and not (i.mnemonic!='lea' and any(o.type==s.d.X86_OP_MEM for o in i.operands)) and not any(v in graph['fixups'] for v in range(i.address,i.address+i.size)) and i.address not in graph['bad']
                if supported:run.append(i);continue
                if len(run)>=2:
                    stats['register_runs']+=1
                    runs.append((graph,list(run)))
                run=[]
    runs.sort(key=lambda pair:(-sum(i.mnemonic in ['lea','shl','sal','imul','add','sub','neg'] for i in pair[1]),-len(pair[1]),pair[1][0].address))
    for graph,run in runs:
                if len(run)>=2:
                    # Whole register run first, followed by bounded suffixes.
                    for size in dict.fromkeys([len(run),min(12,len(run)),min(6,len(run))]):
                        if size>64:stats['over_64_instruction_run_deferred']+=1;continue
                        chunk=run[-size:];blob=b''.join(bytes(j.bytes) for j in chunk)
                        try:result=search(blob,seconds=1.5,max_candidates=256)
                        except (ValueError,AssertionError,s.z.Z3Exception) as e:stats['unsupported_model']+=1;continue
                        stats['searched_runs']+=1
                        if result['alternatives']:
                            sites.append(dict(image_SHA256=row['sha256'],source=str(path),RVA=chunk[0].address,original=blob.hex(),original_assembly=[j.mnemonic+' '+j.op_str for j in chunk],whole_register_run=size==len(run),result=result,unknown_indirect_jumps=len(graph['unknown']),all_alternative_entries_closed=False,relocations='No overlap in selected bytes; full reference closure pending',potential_bytes=max(a['bytes_saved'] for a in result['alternatives']),certified=0,assigned=0,reused=0,dynamic_frequency=None,asynchronous_observers_closed=False,integration=False))
                        if stats['searched_runs']>=window_cap:return dict(source=row,stats=dict(stats),sites=sites,seconds=time.monotonic()-begin,remaining_runs_not_searched=True)
    return dict(source=row,stats=dict(stats),sites=sites,seconds=time.monotonic()-begin,remaining_runs_not_searched=False)

def main():
    p=argparse.ArgumentParser();p.add_argument('--seconds',type=int,default=180);p.add_argument('--images',type=int,default=8);p.add_argument('--revision',default='synthesis');a=p.parse_args();assert a.revision.replace('-','').isalnum();folder=OUT/a.revision;folder.mkdir(parents=True,exist_ok=True)
    inventory=R/'reports/performance-v60/corpus/inventory.json';allrows=json.loads(inventory.read_text())['images'];priority={'ntoskrnl.exe','ntdll.dll','kernel32.dll','user32.dll','gdi32.dll','win32k.sys','msvcrt.dll'}
    rows=sorted(allrows,key=lambda r:(Path(r['path']).name.lower() not in priority,-r.get('priority',0),r['path']));processed=0;start=time.monotonic()
    for row in rows:
        if row.get('format')!='PE':continue
        dest=folder/(row['sha256']+'.json')
        if dest.exists():continue
        if processed>=a.images or time.monotonic()-start>=a.seconds:break
        try:report=scan(row)
        except Exception as e:report=dict(source=row,status='SOURCE_OR_DECODER_ERROR_NOT_CERTIFIED',error=type(e).__name__+': '+str(e))
        dest.write_text(json.dumps(report,indent=2));processed+=1;print(Path(row['path']).name,report.get('stats'),len(report.get('sites',[])),flush=True)
    reports=[json.loads(p.read_text()) for p in folder.glob('*.json')];summary=dict(status='CHECKPOINTED_CORPUS_RESEARCH_WORK_REMAINS',inventory_SHA256=sha(inventory),available_images=len(allrows),processed_images=len(reports),searched_runs=sum(r.get('stats',{}).get('searched_runs',0) for r in reports),sites=sum(len(r.get('sites',[])) for r in reports),alternatives=sum(len(v['result']['alternatives']) for r in reports for v in r.get('sites',[])),ISA='386',grammar_source_SHA256=sha(R/'synth_x86_perf_v61.py'),CPU_costs_measured_for_corpus_sites=False,frequency_measured=False,certified_space=0,assigned_space=0,reused_space=0,integrations=0)
    (OUT/(a.revision+'-progress.json')).write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
