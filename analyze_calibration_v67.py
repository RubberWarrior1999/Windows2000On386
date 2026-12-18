"""Compare fixed native loop clocks; do not promote an optimization from this."""
import json
import statistics
import struct
import sys
from io_patterns_v66 import fnv
from v67_common import OUT,sha


def lcg_result(n):
    a,c,mul,add=1664525,1013904223,1,0
    while n:
        if n&1:mul,add=(a*mul)&0xffffffff,(a*add+c)&0xffffffff
        a,c=(a*a)&0xffffffff,(c*(a+1))&0xffffffff
        n>>=1
    return (mul*0x67abc123+add)&0xffffffff


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text());owners={};stages=[];consistent=True
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());table=c.get('calibration_records')
        if table is None:continue
        key=tuple(c['phase']['values'][5:7]);bound=(c['source_payload_SHA256']==build['exe_sha256']
                and c['all_RAM_record_checksums_valid'] and all(x['matches'] for x in c['images']+c['kernel_live_windows']))
        checks=all(fnv(struct.pack('<31I',*r[:31]))==r[31] for r in table)
        stages.append(dict(checkpoint=c['number'],SHA256=sha(path),creation=key,source_bound=bound,record_checksums=checks))
        if key in owners:
            if owners[key]!=table:consistent=False
        else:owners[key]=table
    boots=[]
    for key,t in owners.items():
        meta=t[0];frequency=meta[1]+(meta[2]<<32);rows=[]
        valid=frequency>0 and meta[3]==meta[10]==meta[11]==meta[17]==1 and meta[12]==3
        for i,r in enumerate(t[1:7]):
            n=[262144,1048576,4194304][i//2];repeat=i%2
            a=r[4]+(r[5]<<32);b=r[6]+(r[7]<<32)
            kernel=(r[12]+(r[13]<<32))-(r[10]+(r[11]<<32))
            user=(r[16]+(r[17]<<32))-(r[14]+(r[15]<<32))
            ticks=(r[9]-r[8])&0xffffffff
            passed=(r[1]==n and r[2]==repeat and r[3]==lcg_result(n) and r[18]==15
                    and b>a and kernel>=0 and user>=0 and ticks<0x80000000 and r[20]==0x80 and r[21]==2)
            valid=valid and passed
            rows.append(dict(iterations=n,repeat=repeat,passed=passed,checksum=r[3],
                             QPC_ticks=b-a,QPC_seconds=(b-a)/frequency if frequency else None,
                             GetTickCount_ms=ticks,process_kernel_100ns=kernel,process_user_100ns=user,
                             process_CPU_seconds=(kernel+user)/10_000_000))
        boots.append(dict(creation=key,controlled_measurement_pass=valid,QPC_frequency=frequency,
                          registry_MHz=(meta[6] if meta[5]==0 and meta[7]==4 and meta[6]>0 else None),
                          registry_query_status=meta[5],rows=rows))
    ratios=[]
    if len(boots)==2:
        for n in [262144,1048576,4194304]:
            a=[r for r in boots[0]['rows'] if r['iterations']==n];b=[r for r in boots[1]['rows'] if r['iterations']==n];entry=dict(iterations=n)
            for field in ['QPC_seconds','GetTickCount_ms','process_CPU_seconds']:
                av=statistics.median(x[field] for x in a);bv=statistics.median(x[field] for x in b)
                entry[field+'_warm_over_cold']=bv/av if av else None
            ratios.append(entry)
    complete=(len(boots)==2 and consistent and all(x['source_bound'] and x['record_checksums'] for x in stages)
              and all(b['controlled_measurement_pass'] for b in boots))
    result=dict(status='TWO_BOOT_CALIBRATION_DATA_PASS' if complete else 'CALIBRATION_INCOMPLETE_OR_UNQUALIFIED',
                stages=stages,boots=boots,repeated_snapshots_consistent=consistent,warm_over_cold=ratios,
                exclusive_emulated_cycles=None,hardware_clock_or_global_timer_changed=False,
                optimization_admitted=False,causal_emulator_regression_proven=False,
                scope='The fixed register loop includes ordinary interrupts. Process CPU time brackets include API overhead and have tick granularity. Registry MHz is an observation, not hardware certification.')
    (case/'clock-calibration-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
