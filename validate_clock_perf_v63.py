"""Independent host verification of every raw PIT/QPC bracket."""
import json,re
from perf_storage_v59 import R,OUT as STORE,sha

def parse(text):
    lines=text.splitlines();assert lines[0]=='V63 PIT CALIBRATION BEGIN' and 'V63 PIT CALIBRATION PASS' in lines
    freq=[int(x.split()[1],16) for x in lines if x.startswith('FREQUENCY ')];assert freq==[1193182]
    samples=[]
    for line in lines:
        if not line.startswith('SAMPLE '):continue
        x=[int(y,16) for y in line.split()[1:]];assert len(x)==6
        index,a,b,c,d,q=x;assert index==len(samples) and all(0<=v<=65535 for v in [a,b,c,d])
        valid=a>=b>=c>=d;bounds=[b-c,a-d] if valid else None
        samples.append(dict(index=index,raw_PIT=[a,b,c,d],QPC_delta=q,nonrollover=valid,bounds=bounds,within_bracket=valid and bounds[0]<=q<=bounds[1]))
    assert len(samples)==64
    valid=[x for x in samples if x['nonrollover']];assert len(valid)>=32 and all(x['within_bracket'] for x in valid)
    declared=[x for x in lines if x.startswith('RESULT ')];assert len(declared)==1
    assert re.fullmatch(r'RESULT valid [0-9a-f]{8} skipped_rollover [0-9a-f]{8} violations 00000000',declared[0])
    a=declared[0].split();assert int(a[2],16)==len(valid) and int(a[4],16)==64-len(valid)
    return dict(passed=True,QPC_hz=freq[0],valid=len(valid),rollover_skipped=64-len(valid),violations=0,samples=samples,PIT_tick_ns=1e9/freq[0],empty_QPC_pair_cost_is_not_clock_resolution=True,Ring0_costs_transferred_to_Ring3=False)

def main():
    source=STORE/'windows/v63-ring3-high-b4/ring3-result.json';data=json.loads(source.read_text());assert not data['binary_drift'] and 'EXIT 00000000' in data['logs']['/B62WR.TXT']
    result=parse(data['logs']['/B63PIT.TXT']);result['record_SHA256']=sha(source)
    dest=R/'reports/performance-v63/PIT-calibration/verified.json';assert not dest.exists();dest.write_text(json.dumps(result,indent=2));print('PIT_QPC_BRACKETS_PASS',result['valid'])
if __name__=='__main__':main()
