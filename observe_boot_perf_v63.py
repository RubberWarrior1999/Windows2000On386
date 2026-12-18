"""Reuse exact NT5 readers with new output destinations, preserving prior reports."""
import argparse,inspect,json,sys
from perf_storage_v59 import R,sha
import qualify_sfc_native_perf_v62 as sfc
import inspect_vga_sessions_v58 as vga

def observe(label):
    assert label.startswith('perf-v63-') and all(c.isalnum() or c=='-' for c in label)
    code=inspect.getsource(sfc.main)
    old="R/'reports/performance-v62'";assert code.count(old)==1
    code=code.replace(old,"R/'reports/performance-v63'")
    scope=dict(sfc.__dict__);exec(compile(code,'v63-native-SFC-read-only','exec'),scope)
    before=sys.argv
    try:sys.argv=['v63-reader',label];scope['main']()
    finally:sys.argv=before
    # Present RAM only: no generic transition PFN or pagefile guess is accepted.
    scope=dict(vga.__dict__,OUT=R/'reports/performance-v63')
    exec(compile(inspect.getsource(vga.main),'v63-present-VGA-only','exec'),scope);scope['main'](label)
    binding=dict(SFC_reader_source_SHA256=sha(sfc.__file__),VGA_reader_source_SHA256=sha(vga.__file__),same_NT5_source_images=True,XP_offsets_imported=False,VGA_present_RAM_only=True,prior_reports_modified=False)
    out=R/'reports/performance-v63'/('observation-binding-'+label+'.json');assert not out.exists();out.write_text(json.dumps(binding,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');a=p.parse_args();observe(a.label)
