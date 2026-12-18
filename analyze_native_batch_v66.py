"""Independent framing/results gates; COMPLETE or zero exit alone is insufficient."""
import argparse,re,gzip
from v66_common import *
from fat_paths_v66 import FATPaths

HEX=r'0x[0-9a-fA-F]{8}'
def number(text,name):
    matches=re.findall(r'^'+re.escape(name)+' ('+HEX+r')\s*$',text,re.M)
    return int(matches[-1],16) if matches else None
def check_time(text):
    faults=[];contexts=[];current=None
    for line in text.splitlines():
        m=re.fullmatch(r'FAULT mode ('+HEX+r') variant ('+HEX+r') events ('+HEX+r')',line)
        if m:current=tuple(int(x,16) for x in m.groups());faults.append(current)
        elif line.startswith('CONTEXT '):contexts.append((current,[int(x,16) for x in line.split()[1:]]))
    pairs={}
    for item,row in contexts:
        if item:pairs[item[:2]]=row
    fault_match=all((mode,0) in pairs and (mode,1) in pairs and len(pairs[mode,0])==13 and pairs[mode,0]==pairs[mode,1] for mode in range(6))
    steps=re.findall(r'^STEP variant ('+HEX+r') events ('+HEX+r') ROI((?: '+HEX+r')*)\s*$',text,re.M)
    step_rows=[dict(variant=int(v,16),events=int(n,16),ROI=[int(x,16) for x in roi.split()]) for v,n,roi in steps]
    formal=read(O/'arithmetic/100-exact24.json');expected=[]
    import arithmetic100_v66 as A
    for variant in (0,1):expected.append([i.address for i in A.decoded(A.NEW if variant else A.OLD)[1]])
    visits=[len(r['ROI'])//len(expected[v]) if len(r['ROI'])%len(expected[v])==0 else 0 for v,r in enumerate(step_rows[:2])]
    steps_ok=len(step_rows)==2 and len(visits)==2 and visits[0]==visits[1]>0 and all(r['variant']==v and r['ROI']==expected[v]*visits[v] for v,r in enumerate(step_rows))
    hardware=re.findall(r'^HW_BREAK variant ('+HEX+r') hits ('+HEX+r') RVA ('+HEX+r') DR6 ('+HEX+r') DR7 ('+HEX+r') EFLAGS ('+HEX+r')\s*$',text,re.M)
    hardware_ok=len(hardware)==2 and all(int(r[0],16)==i and int(r[1],16)==1 and int(r[2],16)==A.RVA and int(r[3],16)&1 for i,r in enumerate(hardware))
    perf=[dict(variant=int(v,16),iterations=int(n,16),milliseconds=int(t,16)) for v,n,t in re.findall(r'^PERF variant ('+HEX+r') iterations ('+HEX+r') milliseconds ('+HEX+r')\s*$',text,re.M)]
    required={'NORMAL_CASES_PER_VARIANT':248,'NORMAL_FAILURES_TOTAL':0,'FAULT_CASES':12,'COW_VARIANTS_COMPLETED':2,'CONCURRENT_API_CALLS':4096,'FAILURES':0}
    checks={name:number(text,name)==value for name,value in required.items()};checks.update(binding='SOURCE_TEXT_BIND_PASS ' in text and 'SOURCE_TEXT_RESTORED_PASS ' in text,complete='\r\nCOMPLETE\r\n' in text,fault_records=set(faults)=={(m,v,1) for m in range(6) for v in range(2)} and len(faults)==12,fault_contexts=fault_match,steps=steps_ok,hardware_breakpoints=hardware_ok,perf=len(perf)==8 and [r['variant'] for r in perf]==[0,1,1,0,1,0,0,1] and all(r['iterations']==1000000 for r in perf))
    controls=[dict(variant=int(v,16),iterations=int(n,16),milliseconds=int(t,16)) for v,n,t in re.findall(r'^PERF_CONTROL variant ('+HEX+r') iterations ('+HEX+r') milliseconds ('+HEX+r')\s*$',text,re.M)]
    return dict(checks=checks,passed=all(checks.values()),faults=faults,contexts=[dict(mode=k[0],variant=k[1],values=v) for k,v in pairs.items()],steps=step_rows,controlled_window_visits_per_API=visits,hardware=hardware,perf=perf,perf_controls=controls,failures=number(text,'FAILURES'),not_a_Server2003_OS_certificate=True,performance_scope='GetTickCount of entire public API inside Windows2000 on86Box; distinct from PIT cycles and physical hardware',new_instruction_boundaries_accepted=True,formal_source_SHA256=formal['source_sha256'])

def check_com(text):
    last=[0]*110;snapshots=0;monotonic=True
    for line in text.splitlines():
        if re.fullmatch(r'(BEFORE|SNAPSHOT|AFTER)( '+HEX+r'){110}',line):
            row=[int(x,16) for x in line.split()[1:]];monotonic&=all(a>=b for a,b in zip(row,last));last=row;snapshots+=1
    objects=re.findall(r'^OBJECT ('+HEX+r') CREATE ('+HEX+r') QI ('+HEX+r') IDENTITY ('+HEX+r') Q_RELEASE ('+HEX+r') ADDREF ('+HEX+r') PAIR_RELEASE ('+HEX+r') FINAL_RELEASE ('+HEX+r')\s*$',text,re.M)
    counts=re.findall(r'^CLASSES ('+HEX+r') OBJECTS ('+HEX+r')\s*$',text,re.M);classes,total=(tuple(int(x,16) for x in counts[-1]) if counts else (0,0));statuses=[list(map(lambda x:int(x,16),r)) for r in objects]
    meta=read(V65/'Windows/instrumentation.json');rows=[dict(consumer_RVA=s['RVA'],recognized=last[2*s['index']],fallback=last[2*s['index']+1]) for s in meta['sites']];previous=read(O/'Windows/COM-R3-complete/analysis.json');old={r['consumer_RVA'] for r in previous['rows'] if r['recognized'] or r['fallback']};seen={r['consumer_RVA'] for r in rows if r['recognized'] or r['fallback']}
    checks=dict(complete='\r\nCOMPLETE\r\n' in text,failures=number(text,'FAILURES')==0,binding='BINDING_PASS\r\n' in text,enumeration=number(text,'ENUM_END')==259,objects=total==len(statuses)==classes*8 and classes>0,individual_results=bool(statuses) and all(r[1]==r[2]==0 and r[3]==1 for r in statuses),counters=snapshots==classes+2 and monotonic,lifetime='CAN_UNLOAD ' in text)
    return dict(checks=checks,passed=all(checks.values()),classes=classes,objects=total,individual_records=len(statuses),counter_snapshots=snapshots,rows=rows,observed_consumers=len(seen),new_vs_R3=sorted(seen-old),recognized=sum(last[::2]),fallback=sum(last[1::2]),refcounts_diagnostic_only=True,system_frequency=False,variant142_or128_applicability=False)

def check_mm(text):
    pattern=r'^(MM62|MM62COW) variant ('+HEX+r') mode ('+HEX+r') seed ('+HEX+r') value ('+HEX+r') shared ('+HEX+r') events ('+HEX+r') state((?: '+HEX+r'){9})\s*$'
    rows=[dict(kind=k,variant=int(v,16),mode=int(m,16),seed=int(s,16),value=int(x,16),shared=int(sh,16),events=int(ev,16),state=[int(x,16) for x in st.split()]) for k,v,m,s,x,sh,ev,st in re.findall(pattern,text,re.M)];seeds=[0,0x7fffffff,0xffffffff,0x10203040];pairs={(r['mode'],r['seed'],r['variant']):r for r in rows}
    checks=dict(complete='MM62 COMPLETE\r\n' in text,zero_failures=number(text,'MM62 FAILURES')==0,records=len(rows)==48 and len(pairs)==48,domain=set(pairs)=={(m,s,v) for m in range(6) for s in range(4) for v in range(2)})
    checks['state_and_values']=checks['domain'] and all(pairs[m,s,0]['state']==pairs[m,s,1]['state'] and all(pairs[m,s,v]['value']==(seeds[s]+(7 if m==4 else 1))&0xffffffff and pairs[m,s,v]['events']==(1 if m in (1,2,3) else 0) and (m!=5 or pairs[m,s,v]['shared']==seeds[s]) for v in (0,1)) for m in range(6) for s in range(4))
    return dict(checks=checks,passed=all(checks.values()),rows=rows,scope='Existing48 controlled Windows2000 A/B helper cases151/142; changed fallback observed with writable target. Other MM cases follow recognized path. No128 or global stack-lifetime certificate',certified_reusable_bytes=0)

def main():
    p=argparse.ArgumentParser();p.add_argument('--label',default='v66-native-batch-r1');p.add_argument('--live',action='store_true');a=p.parse_args();closed=False
    close=R/'reports'/a.label/'host-close.json'
    if close.exists():closed=read(close).get('process_exited') is True
    if not a.live:assert closed,'Wait for owned VM close before final qualification'
    fs=FATPaths(PRIVATE);logs={};identity=[]
    try:
        for path in ['/BX66CTL.TXT','/RTL66.TXT','/DXT66R4.TXT','/DXT61.TXT']:
            if fs.exists(path):logs[path]=fs.content(path,max_bytes=1<<20)
        if closed:
            for row in read(O/'Windows/native-batch/installation.json')['files']:
                actual=hashlib.sha256(fs.content(row['path'])).hexdigest();identity.append(dict(path=row['path'],expected_SHA256=row['SHA256'],actual_SHA256=actual,matched=actual==row['SHA256']))
            path='/WINNT.1/SYSTEM32/DXT65.DLL';actual=hashlib.sha256(fs.content(path)).hexdigest();identity.append(dict(path=path,expected_SHA256=sha(V65/'Windows/DXT65.DLL'),actual_SHA256=actual,matched=actual==sha(V65/'Windows/DXT65.DLL')))
    finally:fs.close()
    folder=O/'Windows/native-batch'/a.label;folder.mkdir(exist_ok=True);results={}
    for path,raw in logs.items():
        digest=hashlib.sha256(raw).hexdigest();dest=folder/(path[1:]+'.'+digest+'.gz')
        if not dest.exists():dest.write_bytes(gzip.compress(raw,mtime=0))
        assert gzip.decompress(dest.read_bytes())==raw;text=raw.decode('ascii');assert all(n in (9,10,13) or 32<=n<=126 for n in raw)
        if path=='/RTL66.TXT':result=check_time(text)
        elif path=='/DXT66R4.TXT':result=check_com(text)
        elif path=='/DXT61.TXT':result=check_mm(text)
        else:result=dict(text=text)
        result.update(log_SHA256=digest,log_bytes=len(raw),archive=str(dest));results[path]=result
    controller=logs.get('/BX66CTL.TXT',b'').decode('ascii');exits={name:int(code,16) for name,code in re.findall(r'CHILD_EXIT (\S+) ('+HEX+r')',controller)}
    for path,name in [('/RTL66.TXT','RTL66.EXE'),('/DXT66R4.TXT','B66R4.EXE'),('/DXT61.TXT','B66MM.EXE')]:
        if path in results:results[path]['process_exit']=exits.get(name);results[path]['qualified_native_component_test']=closed and bool(identity) and all(r['matched'] for r in identity) and results[path]['passed'] and exits.get(name)==0
    result=dict(label=a.label,closed=closed,qualification='LIVE_REVIEW_ONLY' if not closed else 'CLOSED_COMPONENT_RESULTS',results=results,closed_file_identities=identity,OS_deployment_admitted=False,ISO_promoted=False)
    save('Windows/native-batch/'+a.label+('/live-analysis.json' if not closed else '/analysis.json'),result);print({k:dict(passed=v.get('passed'),qualified=v.get('qualified_native_component_test'),failures=v.get('failures'),bytes=v['log_bytes']) for k,v in results.items()},flush=True)

if __name__=='__main__':main()
