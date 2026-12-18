"""Reader bound to the v64 host ABI; prior reader and reports are unchanged."""
import inspect,struct
from perf_storage_v59 import R
import observer_reader_perf_v63 as previous

source=inspect.getsource(previous.Reader).replace('class Reader:','class Base:').replace("reports/performance-v63/profiler-r2","reports/performance-v64/profiler")
source=source.replace('nc*376','nc*2168').replace('n*376','n*2168')
source=source.replace('targets.append(dict(',"contexts=[dict(CR3=v[0],hits=v[1]) for v in [struct.unpack_from('<I4xQ',traw,n*2168+120+j*16) for j in range(128)] if v[1]];targets.append(dict(contexts=contexts,")
scope=dict(previous.__dict__);exec(compile(source,'v64-host-counter-layout','exec'),scope);Base=scope['Base']
TRACE_FIELDS='entries complete_fast complete_fallback censored body_debit completed_body_debit negative_debits internal_aborts entry_jumps entry_jump_debit inclusive_model_ticks ownership_unavailable'.split()

class Reader(Base):
    def capture(self,handle):
        ram,result=super().capture(handle);base=self.base(handle)
        def read(name,n):
            assert len(self.symbols[name])==1,(name,self.symbols.get(name));return previous.probe.read(handle,base+self.symbols[name][0],n)
        result['v64']=dict(UD_total=struct.unpack('<Q',read('p64_ud_total',8))[0],UD_unattributed=struct.unpack('<Q',read('p64_ud_unattributed',8))[0],read_failure_reasons=list(struct.unpack('<8Q',read('p64_read_reason',64))),guard_taken=list(struct.unpack('<10Q',read('p64_guard_taken',80))),guard_samples=[list(struct.unpack_from('<16I',read('p64_guard_samples',640),n*64)) for n in range(10)],helper_traces=[dict(zip(TRACE_FIELDS,struct.unpack_from('<12Q',read('p64_traces',576),n*96))) for n in range(6)])
        assert struct.unpack('<Q',read('tsc',8))[0]==result['model_tsc'];return ram,result
