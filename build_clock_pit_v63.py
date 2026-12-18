"""Read-only PIT/QPC bracket fixture for an isolated UP Windows 2000 guest."""
import json,subprocess,argparse
from perf_storage_v59 import R,sha
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v63/PIT-calibration'

def main():
    global OUT
    p=argparse.ArgumentParser();p.add_argument('--attempt',type=int,default=1);a=p.parse_args()
    assert 1<=a.attempt<=9
    if a.attempt>1:OUT=OUT/('attempt0'+str(a.attempt))
    OUT.mkdir(exist_ok=False)
    cc=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(cc),'-I'+str(cc.parent.parent/'include/ddk'),'-march=i386','-mno-sse','-mno-mmx','-D_WIN32_WINNT=0x0500','-DNTDDI_VERSION=0x05000400','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-shared',
          '-Wl,--subsystem,native','-Wl,--entry,_DriverEntry@8','-Wl,--image-base,0x10000','-Wl,--major-os-version,5,--minor-os-version,0,--major-subsystem-version,5,--minor-subsystem-version,0',
          '-o',str(OUT/'V63PIT.SYS'),str(R/'clock_pit_driver_v63.c'),'-lntoskrnl','-lhal']
    result=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000)
    (OUT/'compile.txt').write_text(result.stdout+result.stderr)
    assert result.returncode==0,result.stderr
    pefile=dependency('pefile');driver=pefile.PE(str(OUT/'V63PIT.SYS'));imports={}
    for imp in driver.DIRECTORY_ENTRY_IMPORT:
        dll=imp.dll.decode();source={'ntoskrnl.exe':'ntoskrnl.exe','hal.dll':'hal.dll'}[dll.lower()]
        pe=pefile.PE(str(R/'reports/performance-v62/active'/source));exports={x.name for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
        assert all(x.name in exports for x in imp.imports)
        imports[dll]=[x.name.decode() for x in imp.imports]
    client=build(R/'clock_pit_client_v63.c',OUT/'pit-client.exe',['-lkernel32','-ladvapi32'])
    record=dict(driver_SHA256=sha(OUT/'V63PIT.SYS'),driver_source_SHA256=sha(R/'clock_pit_driver_v63.c'),client=client,compiler_SHA256=sha(cc),arguments=args,imports=imports,
        scope='UP-only, no arbitrary memory or port IOCTL; buffered fixed-size result; latch/read PIT channel0, no timer reprogramming, IF saved/restored per bounded sample. No native instruction cost transfers from CPL0.',
        samples=64,rollovers_explicitly_excluded=True,qualification='PENDING_WINDOWS_FIXTURE',memory_protections_relaxed=False,general_CMPXCHG8B_handler_changed=False)
    (OUT/'build.json').write_text(json.dumps(record,indent=2))
    (R/'reports/performance-v63/PIT-calibration-current.json').write_text(json.dumps(dict(path=str(OUT),build_SHA256=sha(OUT/'build.json')),indent=2))
    print('BUILT_PIT_FIXTURE',record['driver_SHA256'],imports)

if __name__=='__main__':main()
