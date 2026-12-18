"""Finite paired QPC matrices; retain every observation and the AA noise gate."""
import statistics

def words(row):
    if isinstance(row,list):assert len(row)==32;return row
    return [row['id'],row['kind'],row['n'],row['mismatches']]+[row['field'+str(i)] for i in range(4,31)]+[row['record_crc']]

def matrix(rows,loads,frequency,expected_return,epoch_masks=False):
    assert frequency>0
    rows=[words(row) for row in rows];assert len(rows)==len(loads)*12
    results=[]
    for n in loads:
        pairs={0:[],1:[]}
        for r in rows:
            if r[2]!=n:continue
            aa,order=r[3],r[4];assert aa in [0,1] and order in [0,1]
            if epoch_masks:assert r[30]==(15 if aa else (0x906 if order else 0x609))
            legs=[]
            for leg in range(4):
                at=10+leg*5;start=r[at]+(r[at+1]<<32);end=r[at+2]+(r[at+3]<<32)
                assert 0<=end-start<1<<32 and end-start==r[6+leg]
                assert r[at+4]==(expected_return*n)&0xffffffff
                legs.append(dict(start_QPC=start,end_QPC=end,duration=end-start,return_checksum=r[at+4]))
            assert all(legs[i]['end_QPC']<=legs[i+1]['start_QPC'] for i in range(3))
            a,b=([0,3],[1,2]) if order==0 else ([1,2],[0,3])
            original=sum(legs[i]['duration'] for i in a)/2/n
            alternative=sum(legs[i]['duration'] for i in b)/2/n
            effect=original-alternative
            # Subtract integer totals first, avoiding avoidable float loss.
            effect=(sum(legs[i]['duration'] for i in a)-sum(legs[i]['duration'] for i in b))/2/n
            pairs[aa].append(dict(row_id=r[0],order='BAAB' if order else 'ABBA',legs=legs,saved_ticks_per_operation=effect,original_ticks_per_operation=original,alternative_ticks_per_operation=alternative))
        assert all(len(pairs[k])==6 and sum(p['order']=='ABBA' for p in pairs[k])==3 for k in [0,1])
        pad=4/n;noise=max(abs(p['saved_ticks_per_operation']) for p in pairs[1])+pad
        effects=[p['saved_ticks_per_operation'] for p in pairs[0]];interval=[min(effects)-pad,max(effects)+pad];median=statistics.median(effects)
        results.append(dict(n=n,AA_noise_envelope_ticks_per_operation=noise,AB_interval_ticks_per_operation=interval,median_saved_ticks_per_operation=median,median_saved_guest_QPC_us=median*1e6/frequency,exceeds_AA_envelope=interval[0]>noise,quantization_padding_ticks_per_operation=pad,all_pairs=pairs))
    common=[max(r['AB_interval_ticks_per_operation'][0] for r in results),min(r['AB_interval_ticks_per_operation'][1] for r in results)]
    return dict(loads=results,QPC_frequency=frequency,all_loads_exceed_AA=all(r['exceeds_AA_envelope'] for r in results),common_per_operation_interval=common,common_interval_nonempty=common[0]<=common[1],fixed_matrix_complete=True,discarded_observations=0,scope='Guest elapsed QPC per declared public operation; not exclusive cycles, host wall time or a whole-Windows speedup')

def verify_historical_parser():
    import json
    from v67_common import OUT
    from analyze_msvcrt_campaign_v66 import timing
    cp=json.loads((OUT/'original-boot/run01/checkpoint-1.json').read_text());rows=cp['rows'];old=timing(rows,0);clock=words(rows[10]);new=matrix(rows[12:],[16384,65536,262144],clock[2]+(clock[3]<<32),clock[11],True)
    for a,b in zip(old['loads'],new['loads']):
        assert a['n']==b['n'] and a['AA_noise_envelope_ticks_per_call']==b['AA_noise_envelope_ticks_per_operation']
        assert a['AB_interval_ticks_per_call']==b['AB_interval_ticks_per_operation'] and a['median_saved_ticks_per_call']==b['median_saved_ticks_per_operation'] and a['exceeds_AA_envelope']==b['exceeds_AA_envelope']
    assert not new['all_loads_exceed_AA']
    print('MATCHED_PARSER_HISTORICAL_NOISE_REJECTION_REPRODUCED',flush=True)

if __name__=='__main__':verify_historical_parser()
