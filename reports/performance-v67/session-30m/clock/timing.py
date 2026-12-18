"""Source and RAM binding of QPC/QPF, raw per-boot monotonicity and PIT checks."""
from clock_common import *
from perf_storage_objects_v59 import Memory
import gzip,struct,statistics
from collections import Counter,defaultdict
HZ=1193182
def pack(r):
    b=struct.pack('<32I',*r);v=2166136261
    for c in b[:124]:v=((v^c)*16777619)&0xffffffff
    assert v==r[31]
    return b
def u64(row,k):return row[k]|row[k+1]<<32
def info(vals):
    return dict(n=len(vals),min=min(vals),median=statistics.median(vals),max=max(vals))
def main():
    for f in ['cpu_calibration_v67.h','math_timing_matrix_v67.h','guest_installed_msvcrt_timing_v67.c','clock_pit_driver_v63.c']:
        read(ROOT/f)
    k,nt=qpc_images()
    hal=image('hal.dll','7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a')
    assert export(hal,'KeQueryPerformanceCounter')==0x801c
    hb=0x80062000
    loaded=bytearray(hal.get_data(0x801c,0x103));relocs=[]
    for d in hal.DIRECTORY_ENTRY_BASERELOC:
        for item in d.entries:
            if 0x801c<=item.rva<0x811f and item.type:
                assert item.type==3
                i=item.rva-0x801c
                struct.pack_into('<I',loaded,i,struct.unpack_from('<I',loaded,i)[0]+hb-hal.OPTIONAL_HEADER.ImageBase)
                relocs.append(hex(item.rva))
    assert len(relocs)==16 and struct.unpack_from('<I',loaded,0x809d-0x801c)[0]==HZ
    windows=[(0x7c594623,k.get_data(0x24623,0x7e)),(0x7c571364,struct.pack('<I',0x77f8896c)),
             (0x77f8896c,nt.get_data(0x896c,14)),(hb+0x801c,bytes(loaded))]
    history=[];qpc_total=0;gaps_total=0
    for run,cps in [(13,[2,4]),(15,[2,4]),(16,[2,4]),(20,[3,6]),(22,[3])]:
        folder=V67/'original-boot'/f'run{run}'
        build=load(folder/'build.json')
        for checkpoint in cps:
            pair=[load(folder/f'checkpoint-{j}.json')for j in (checkpoint-1,checkpoint)]
            cp=pair[-1];table_name={20:'remainder_api_records',22:'installed_api_records'}.get(run,'calibration_records')
            table=cp[table_name]
            assert pair[0][table_name]==table and cp['phase']['values'][5:7]==pair[0]['phase']['values'][5:7]
            assert all(rec['all_RAM_record_checksums_valid'] and rec['source_payload_SHA256']==build['exe_sha256'] for rec in pair)
            packed=b''.join(pack(r) for r in table)
            gz=read(folder/f'checkpoint-{checkpoint}-RAM.gz')
            assert sha(gz)==cp['RAM_archive_SHA256']
            ram=gzip.decompress(gz)
            assert sha(ram)==cp['RAM_SHA256'] and len(ram)==32*1024**2
            m=Memory(ram,cp['phase']['CR3'])
            assert all(m.read(address,len(data))==data for address,data in windows)
            halclock=struct.unpack('<QQI',m.read(hb+0x8680,20))
            frequency=u64(table[4 if run==20 else 0],1)
            assert frequency==HZ
            seq=[];measurement=[];timings=defaultdict(list)
            if run in [20,22]:
                for r in table[12:84]:
                    assert r[5]==15
                    for leg in range(4):
                        start=u64(r,10+leg*5);end=u64(r,12+leg*5)
                        assert end-start==r[6+leg] and 0<end-start<2**32
                        seq.extend([start,end]);timings[r[2]].append(end-start)
                assert len(seq)==576
            else:
                for r in table[1:7]:
                    assert r[18]==15
                    start=u64(r,4);end=u64(r,6);seq.extend([start,end])
                    elapsed=end-start;tick_ms=(r[9]-r[8])&0xffffffff
                    measurement.append(dict(n=r[1],tickcount_ms=tick_ms,QPC_ticks=elapsed,
                           tickcount_minus_QPC_ms=round(tick_ms-1000*elapsed/HZ,6)))
                    timings[r[1]].append(elapsed)
            diff=[b-a for a,b in zip(seq,seq[1:])]
            hist=dict(run=run,checkpoint=checkpoint,table_SHA256=sha(packed),confirmed_against_previous_checkpoint=True,
                cold_or_warm='cold' if checkpoint==cps[0] else 'warm',QPF=frequency,
                active_HAL=dict(base=hex(hb),clock_base=halclock[0],previous=halclock[1],reload=halclock[2]),
                total_QPC_reads=len(seq),strict_backward_steps=sum(v<0 for v in diff),ties=sum(v==0 for v in diff),
                intra_boot_consecutive_ticks=info(diff),ticks_per_leg={str(key):info(values)for key,values in timings.items()},
                paired_outer_tickcount=measurement,first=seq[0],last=seq[-1])
            history.append(hist)
            qpc_total+=len(seq);gaps_total+=len(diff)
            print(run,checkpoint,len(seq),min(diff),halclock[-1],flush=True)
            del m,ram
    raw=REPORT/'performance-v59/windows/v63-ring3-high-b4/ring3-result.json'
    p=load(raw);verified=load(REPORT/'performance-v63/PIT-calibration/verified.json')
    assert sha(raw.read_bytes())==verified['record_SHA256']
    s=p['logs']['/B63PIT.TXT'].splitlines()
    assert [int(l.split()[1],16)for l in s if l.startswith('FREQUENCY ')]==[HZ]
    q=[];margins=[];left=[];right=[]
    for line in s:
        if not line.startswith('SAMPLE '):continue
        i,a,b,c,d,v=[int(t,16)for t in line.split()[1:]]
        assert i==len(q) and a>=b>=c>=d and b-c<=v<=a-d
        q.append(v);left.append(v-(b-c));right.append((a-d)-v);margins.append(min(left[-1],right[-1]))
    assert len(q)==64
    pit=dict(ring0_intervening_latches=True,QPF_Hz=HZ,nominal_tick_ns=1.e9/HZ,
        samples=len(q),delta_ticks=Counter(q),margin_to_either_boundary=info(margins),
        left=info(left),right=info(right),nonrollovers=64,independent_clock=False)
    wall=[r['tickcount_minus_QPC_ms']for h in history for r in h['paired_outer_tickcount']]
    out=dict(sources=SOURCES,windows=[dict(address=hex(at),length=len(b),SHA256=sha(b))for at,b in windows],
        HIGHLOW=relocs,history=history,PIT=pit,GTC_outer_minus_QPC_ms=info(wall),
        QPF_tests=len(history),total_reads=qpc_total,adjacent_comparisons=gaps_total,
        backward_steps=sum(h['strict_backward_steps']for h in history),ties=sum(h['ties']for h in history),
        scope='One matched pair of checkpoint tables per process. Timing reads ordered only within each process, GTC surrounds QPC. Run22 cold is partial evidence from an interrupted campaign. PIT shares the timebase with QPC. No proof of UTC accuracy, latency, all calls, hardware or MP.')
    print('summary',qpc_total,gaps_total,pit,info(wall),save('timing.json',out))
if __name__=='__main__':main()
