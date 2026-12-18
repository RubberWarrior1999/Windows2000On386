"""Qualify only a completed, source-bound workload; absent evidence is not zero."""
import argparse,re
from active_helpers_v58 import R,read,sha
from contracts_v61 import OUT,put

def validate(document,meta,boot):
    log=document.get('log') or '';errors=[];lines=log.splitlines();calls=[]
    pattern=r'^(MM62(?:COW)?) variant (0x[0-9a-f]+) mode (0x[0-9a-f]+) seed (0x[0-9a-f]+) value (0x[0-9a-f]+) shared (0x[0-9a-f]+) events (0x[0-9a-f]+) state((?: 0x[0-9a-f]+){9})$'
    for line in lines:
        m=re.fullmatch(pattern,line)
        if m:
            vals=list(map(lambda x:int(x,16),m.groups()[1:7]));calls.append(dict(kind=m[1],variant=vals[0],mode=vals[1],seed=vals[2],value=vals[3],shared=vals[4],events=vals[5],state=[int(x,16) for x in m[8].split()],faults=[]))
        elif line.startswith('fault access ') and calls:
            calls[-1]['faults'].append([int(x,16) for x in re.findall(r'0x[0-9a-f]+',line)])
    seeds=[0,0x7fffffff,0xffffffff,0x10203040];by={(x['mode'],x['seed'],x['variant']):x for x in calls};checks=[]
    if len(calls)!=48 or len(by)!=48:errors.append('Expected 48 unique real-Windows calls')
    for mode in range(6):
        for seed in range(4):
            a,b=by.get((mode,seed,0)),by.get((mode,seed,1))
            if not a or not b:continue
            expected=(seeds[seed]+(7 if mode==4 else 1))&0xffffffff
            okay=a['state']==b['state'] and a['value']==b['value']==expected and a['events']==b['events']==(1 if mode in [1,2,3] else 0)
            addend=7 if mode==4 else 1;initial=seeds[seed]
            flags=(1 if initial+addend>0xffffffff else 0)|(4 if (expected&255).bit_count()%2==0 else 0)|(16 if (initial^addend^expected)&16 else 0)|(64 if expected==0 else 0)|(128 if expected&0x80000000 else 0)|(2048 if (~(initial^addend)&(initial^expected)&0x80000000) else 0)
            for state in [a['state'],b['state']]:
                okay &= [state[i] for i in [0,1,2,4,5]]==[0x3456789a,0x87654321,0x23456789,0xdeadbeef,0x76543210]
                okay &= state[7]==(0x31415926 if mode==4 else 1) and state[8]&0x8d5==flags
            if mode==5:okay &= a['shared']==b['shared']==seeds[seed]
            okay &= all(len(x['faults'])==x['events'] for x in [a,b])
            if mode==1:okay &= all(x['faults'][0][0]==1 for x in [a,b])
            if mode==3:okay &= all(x['faults'][0][0]==0 for x in [a,b])
            checks.append(dict(mode=mode,seed=seed,passed=bool(okay),fault_contexts_logged_equal=a['faults']==b['faults']))
    if any(not c['passed'] for c in checks):errors.append('At least one Windows A/B endpoint or memory observation differs')
    if 'MM62 FAILURES 0x00000000' not in lines or 'MM62 COMPLETE' not in lines:errors.append('Guest MM success markers missing')
    if document.get('probe_sha256')!=meta['program_sha256']:errors.append('Probe hash not bound to current instrumentation')
    if boot.get('bugcheck',['unknown'])[0]!='0x0' or not boot.get('kernel_present') or not boot.get('invisible') or not boot.get('stopped_snapshot'):errors.append('Guest execution binding incomplete or not stopped')
    mm_pass=not errors
    counters={}
    for phase in ['before','after']:
        matches=[line for line in lines if line.startswith(phase+' ')]
        counters[phase]=[int(x,16) for x in re.findall(r'0x[0-9a-f]+',matches[0])] if len(matches)==1 else []
    frequency_errors=[];deltas=None
    if 'BINDING_PASS' not in lines:frequency_errors.append('Live helper, wrapper and all 55 call-site bytes were not verified')
    if any(len(counters[p])!=57 for p in counters):frequency_errors.append('Expected two snapshots of all 57 counters')
    else:
        deltas=[(b-a)&0xffffffff for a,b in zip(counters['before'],counters['after'])]
        if sum(deltas[:55])!=sum(deltas[55:]):frequency_errors.append('Consumer/path totals disagree')
    created=[int(m[1],16) for line in lines if (m:=re.fullmatch(r'created (0x[0-9a-f]+) last 0x[0-9a-f]+',line))]
    if not created or not sum(created):frequency_errors.append('No successful object workload')
    if 'COMPLETE' not in lines:frequency_errors.append('Component workload did not complete')
    if errors:frequency_errors.append('MM/CPU/source execution validation incomplete')
    return dict(MM_AB_passed=mm_pass,MM_AB_errors=errors,MM_AB_calls=calls,MM_AB_pair_checks=checks,frequency_qualified=not frequency_errors,frequency_errors=frequency_errors,consumer_deltas=deltas[:55] if deltas else None,recognized_delta=deltas[55] if deltas else None,fallback_delta=deltas[56] if deltas else None,created_objects=created,scope='Finite single-thread Windows component workload, not application-wide frequency, concurrency or changed-stack-fault closure',certified_bytes=0,integration_certificate=None)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--tag',default='r2');a=ap.parse_args();root=OUT/'DXTMSFT/windows-frequency'
    path=root/('guest-log-protected-v58-'+a.tag+'.json');meta=read(root/'instrumentation.json');bootpath=R/'reports'/('v62-dxt-windows-protected-am386-'+a.tag)/'result.json'
    result=validate(read(path),meta,read(bootpath));result.update(guest_log_sha256=sha(path.read_bytes()),boot_result_sha256=sha(bootpath.read_bytes()),source_image_sha256=meta['source_sha256'],probe_sha256=meta['program_sha256'],CPU='am386-dx40',consumer_map=meta['consumers'])
    config=(root/'vm-protected-v58/86box.cfg').read_text(encoding='utf-8-sig');expected={'cpu_family':'am386dx','cpu_speed':'40000000','cpu_use_dynarec':'0','machine':'asus386','mem_size':'32768'}
    observed={k:re.findall(r'^'+k+r'\s*=\s*(.*?)\s*$',config,re.M) for k in expected};config_ok=all(observed[k]==[v] for k,v in expected.items())
    result.update(configuration_qualified=config_ok,configuration_fields=observed,configuration_sha256=sha(config.encode()))
    if not config_ok:
        result['MM_AB_passed']=False;result['frequency_qualified']=False;result['MM_AB_errors'].append('Actual emulator configuration differs from bound CPU profile')
    put('DXTMSFT/windows-frequency/validated-'+a.tag+'.json',result)
    if result['frequency_qualified']:
        total=sum(result['consumer_deltas']);objects=sum(result['created_objects'])
        put('DXTMSFT/windows-frequency/measured-consumers-'+a.tag+'.json',dict(CPU='am386-dx40',source_image_sha256=meta['source_sha256'],consumers=[dict(item,observed_calls=count,fraction_of_helper_calls=count/total if total else None,calls_per_created_object=count/objects) for item,count in zip(meta['consumers'],result['consumer_deltas'])],recognized_calls=result['recognized_delta'],fallback_calls=result['fallback_delta'],created_objects=objects,per_consumer_path_cross_counts=None,per_second_rate_measured=False,scope='Independent site counts and aggregate path counts during this workload only; zero means observed zero in this interval',integration_certificate=None))
    print({k:v for k,v in result.items() if k in ['MM_AB_passed','MM_AB_errors','frequency_qualified','frequency_errors','recognized_delta','fallback_delta','created_objects']},flush=True)

if __name__=='__main__':main()
