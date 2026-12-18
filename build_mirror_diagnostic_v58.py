"""New probe revision, retaining the failed original and its oracle."""
import json,hashlib
from build_checkpoint_probes_v58 import build
from investigate_boot_v58 import OUT
def main():
    source=OUT/'checkpoint-probes/graphics-mirror.c';original=source.read_text();text=original
    text=text.replace('B58MIR.TXT','B58MR2.TXT').replace('V58 MIRROR GRAPHICS','V58 MIRROR R2 GRAPHICS')
    text=text.replace('int sx=(mode&1)?16:0,sy=(mode&2)?16:0','int sx=(mode&1)?15:0,sy=(mode&2)?15:0')
    text=text.replace('if(pixel(x,y)!=want)fail("MIRROR_PIXEL");','if(pixel(x,y)!=want){out("MIRROR_MODE=");number(mode);out(" X=");number(x);out(" Y=");number(y);out(" GOT=");number(pixel(x,y));out(" WANT=");number(want);out("\\r\\n");fail("MIRROR_PIXEL");}')
    text=text.replace('  mirrors(screen,src);','  out("PRE_MIRROR_FORMAT=");number(bpp);out(" PASS\\r\\n");mirrors(screen,src);')
    folder=OUT/'checkpoint-probes-r2';folder.mkdir(exist_ok=False);c=folder/'graphics.c';c.write_text(text)
    result=build(c,folder/'graphics.exe',['-lkernel32','-lgdi32','-luser32']);result.update(previous_source_SHA256=hashlib.sha256(source.read_bytes()).hexdigest(),change='Negative extent starts at last source pixel 15 instead of rectangle boundary 16; same independent pixel oracle; diagnostic coordinates on failure',native_control_required=True)
    (folder/'manifest.json').write_text(json.dumps(result,indent=2));print('MIRROR R2 BUILT; VALIDATION REQUIRED',flush=True)
if __name__=='__main__':main()
