import inspect,struct
import observer_reader_perf_v64 as old
import observer_reader_perf_v63 as base
scope=dict(base.__dict__)
source=old.source.replace('reports/performance-v64/profiler','reports/performance-v64/profiler-r2')
exec(compile(source,'v64-caller-host-layout','exec'),scope);Base=scope['Base']

class Reader(old.Reader):
    def __init__(self):Base.__init__(self)
    def capture(self,handle):
        ram,result=super().capture(handle);address=self.base(handle)
        def read(name,n):
            assert len(self.symbols[name])==1;return base.probe.read(handle,address+self.symbols[name][0],n)
        count=struct.unpack('<I',read('p64_caller_count',4))[0];assert count<=4096
        raw=read('p64_callers',count*80) if count else b'';fields='pc CR3 FS_base caller hits first last ESP operand kind'.split()
        result['v64']['callers']=[dict(zip(fields,struct.unpack_from('<10Q',raw,80*i))) for i in range(count)]
        result['v64']['caller_overflow']=struct.unpack('<Q',read('p64_caller_overflow',8))[0];result['v64']['caller_unreadable']=struct.unpack('<Q',read('p64_caller_unreadable',8))[0]
        assert struct.unpack('<Q',read('tsc',8))[0]==result['model_tsc'];return ram,result
