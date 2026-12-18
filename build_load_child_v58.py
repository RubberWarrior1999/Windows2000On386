"""Targeted sustained-load/child probe; six-format correctness has a separate run."""
import json,hashlib
from build_checkpoint_probes_v58 import build
from investigate_boot_v58 import OUT
def main():
    old=OUT/'combined-control/probe.c';text=old.read_text();assert text.count('for(f=0;f<6;f++)')==1
    text=text.replace('for(f=0;f<6;f++)','if(!SetStretchBltMode(screen,COLORONCOLOR))fail("STRETCH_MODE");for(f=0;f<0;f++)').replace('B58MR2.TXT','B58LOD.TXT').replace('V58 MIRROR R2 GRAPHICS','V58 SUSTAINED LOAD')
    text=text.replace('start=GetTickCount();round=0;while','out("BEGIN SUSTAINED LOAD 180000 GUEST MS\\r\\n");start=GetTickCount();round=0;while')
    root=OUT/'load-child-r2';root.mkdir(exist_ok=False);source=root/'probe.c';source.write_text(text);r=build(source,root/'probe.exe',['-lkernel32','-lgdi32','-luser32']);r.update(combined_source_SHA256=hashlib.sha256(old.read_bytes()).hexdigest(),six_format_tests_in_this_run=False,prior_six_format_case='checkpoint-graphics-r2',load_guest_ms=180000,child_modes=2,stretch_mode='Explicit COLORONCOLOR even when format loop is skipped')
    (root/'manifest.json').write_text(json.dumps(r,indent=2));print('LOAD AND CHILD PROBE BUILT',flush=True)
if __name__=='__main__':main()
