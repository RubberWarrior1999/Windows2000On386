"""Extract ABI offsets from the pinned v5.2 source, without rebuilding 86Box."""
import hashlib,json,subprocess
from investigate_boot_v58 import OUT
from recover_windows_v57x import R
def main():
    folder=OUT/'instrumentation';folder.mkdir(exist_ok=True);root=R/'86box-v5.2-uart-src/src/include/86box'
    mem=(root/'mem.h').read_text();timer=(root/'timer.h').read_text();svga=(root/'vid_svga.h').read_text()
    mem=mem[mem.index('typedef struct _mem_mapping_'):mem.index('} mem_mapping_t;')+len('} mem_mapping_t;')]
    timer=timer[timer.index('typedef struct pc_timer_t'):timer.index('} pc_timer_t;')+len('} pc_timer_t;')]
    svga=svga[svga.index('typedef struct hwcursor_t'):svga.index('} svga_t;')+len('} svga_t;')]
    video=(root/'video.h').read_text();rgb=video[video.index('typedef struct rgb_t'):video.index('} rgb_t;')+len('} rgb_t;')];assert 'typedef rgb_t PALETTE[256];' in video
    text='#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n#define USE_PCEM_TIMER\ntypedef struct monitor_t monitor_t;\n'+rgb+'\ntypedef rgb_t PALETTE[256];\n'+mem+'\n'+timer+'\n'+svga+'\n'
    fields=['mapping','vram','vram_max','vram_mask','crtc','memaddr_latch','seqregs','gdcreg','attrregs']
    text+='int main(void){printf("pointer %zu\\n",sizeof(void*));'
    for f in fields:text+='printf("'+f+' %zu\\n",offsetof(svga_t,'+f+'));'
    for f in ['base','size','priv','read_b']:text+='printf("map_'+f+' %zu\\n",offsetof(mem_mapping_t,'+f+'));'
    text+='return 0;}\n';src=folder/'layout.c';src.write_text(text);exe=folder/'layout.exe'
    compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/gcc.exe'
    result=subprocess.run([str(compiler),str(src),'-o',str(exe)],capture_output=True,text=True,creationflags=0x08000000);assert result.returncode==0,result.stderr
    result=subprocess.run([str(exe)],capture_output=True,text=True,creationflags=0x08000000,check=True);fields={line.split()[0]:int(line.split()[1]) for line in result.stdout.splitlines()};assert fields['pointer']==8
    report=dict(fields=fields,headers=[dict(path=str(root/n),sha256=hashlib.sha256((root/n).read_bytes()).hexdigest()) for n in ['mem.h','timer.h','vid_svga.h','video.h']],source_sha256=hashlib.sha256(src.read_bytes()).hexdigest(),scope='Source-derived MS x64-compatible struct layout, validated against self pointer and executable callbacks at runtime; not a bit-reproducible source/binary claim')
    (folder/'layout.json').write_text(json.dumps(report,indent=2));print(fields)
if __name__=='__main__':main()
