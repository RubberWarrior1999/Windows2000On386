import hashlib,json,subprocess
from investigate_boot_v58 import OUT
from recover_windows_v57x import R
def main():
    folder=OUT/'graphics';folder.mkdir(exist_ok=True);source=R/'guest_graphics_v58.c';exe=folder/'probe.exe'
    compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(source),'-lkernel32','-lgdi32','-luser32']
    p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    (folder/'probe.json').write_text(json.dumps(dict(source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),formats=[1,4,8,16,24,32],ROPs=7,stretch_scale=2,text_reference='same font in compatible bitmap',load_guest_ms=120000,long_term_stability_claim=False),indent=2))
    print(exe)
if __name__=='__main__':main()
