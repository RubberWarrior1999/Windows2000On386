"""Reuse the audited private-desktop runner with an explicit per-CPU plan."""
import sys,json
from pathlib import Path
import direct_386_backend as d

def main():
    profile=sys.argv[1];assert profile in ('am386dx40','intel486dx2','intel486dx4','amd5x86')
    out=d.R/'reports/boolean-v43/benchmarks'/profile
    source=(d.R/'run_strength_microbench_v42.py').read_text()
    start=source.index('    out=d.R/');end=source.index(';plan=json.loads',start)
    source=source[:start]+'    out=Path('+repr(str(out))+')'+source[end:]
    source=source.replace('median(ticks)*40e6','median(ticks)*plan[\'cpu_hz\']')
    source=source.replace("result.update(status='PASS',records=records", "reset_edx=struct.unpack('<I',p.read(child.hProcess,ram+0x6014,4))[0];assert reset_edx==plan['expected_reset_edx'],('Wrong actual emulated CPU',hex(reset_edx),plan['CPU']);result.update(status='PASS',observed_reset_EDX=hex(reset_edx),CPU=plan['CPU'],records=records")
    source=source.replace("if __name__=='__main__':main()",'')
    ns={'__name__':'__private_boolean_runner__'};exec(compile(source,str(out/'runner-frozen.py'),'exec'),ns)
    (out/'runner-frozen.py').write_text(source);ns['main']()

if __name__=='__main__':main()
