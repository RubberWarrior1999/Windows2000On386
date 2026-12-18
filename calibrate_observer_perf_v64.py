"""Requalify CPU/PIT/#UD and more than sixteen contexts, without guest disks."""
import inspect,json,sys
from perf_storage_v59 import R,sha
import calibrate_observer_perf_v63 as previous
from observer_reader_perf_v64 import Reader
OUT=R/'reports/performance-v64/observer-calibration'

def build():
    source=inspect.getsource(previous.build).replace('reports/performance-v63/profiler-r2','reports/performance-v64/profiler')
    source=source.replace('mov edi,0x82000;mov dword ptr [edi],0;mov ecx,500;', 'mov esi,20;xor edx,edx;context_loop:mov cr3,edx;call context_add;add edx,4096;dec esi;jnz context_loop;xor edx,edx;mov cr3,edx;mov edi,0x82000;mov dword ptr [edi],0;mov ecx,500;')
    source=source.replace('clock:xor eax,eax;', 'context_add:add ebx,2;ret;clock:xor eax,eax;')
    scope=dict(previous.__dict__,OUT=OUT);exec(compile(source,'v64-calibration-builder','exec'),scope);scope['build']()
    rawrom=next((OUT/'rom/am386-dx40/roms/machines/asus386').glob('*.bin')).read_bytes();raw=rawrom[0x1000:];pc=0x10000+raw.index(bytes.fromhex('83c302c3'))
    with (OUT/'targets.txt').open('a') as f:f.write(f'{pc:x} 0 3 83c302\n')
    plan=json.loads((OUT/'plan.json').read_text());plan['context_add']=pc;plan['context_count']=20;plan['targets_SHA256']=sha(OUT/'targets.txt');(OUT/'plan.json').write_text(json.dumps(plan,indent=2))

def run():
    source=inspect.getsource(previous.run)
    before="report=dict(passed=True,";assert source.count(before)==1
    check="""context=next(t for t in targets if t['id']==3);assert context['byte_matches']==20 and context['overflow']==0 and len(context['contexts'])==20
        assert sum(x['hits'] for x in context['contexts'])==20
        assert result['v64']['UD_total']==502 and result['v64']['UD_unattributed']==0
        assert sum(row['UD'] for row in rows)==502
        report=dict(passed=True,context_slots_tested=20,contexts_recorded=20,independent_UD_total=502,UD_unattributed=0,"""
    source=source.replace(before,check)
    scope=dict(previous.__dict__,OUT=OUT,Reader=Reader);exec(compile(source,'v64-private-calibration-run','exec'),scope);scope['run']()

if __name__=='__main__':build() if sys.argv[1]=='build' else run()
