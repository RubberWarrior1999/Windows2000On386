"""Same byte-identical R5 consumer, with a small observable native launcher."""
import json
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration-r6';out.mkdir(exist_ok=False)
    previous=json.loads((OUT/'msvcrt-integration-r5/build.json').read_text())
    assert sha(Path(previous['executable']))==previous['exe_sha256']
    source=R/'bootstrap_msvcrt_v66.c';launcher=build(source,out/'bootstrap.exe',['-lkernel32','-Wl,--image-base,0x600000'])
    pe=dependency('pefile').PE(str(out/'bootstrap.exe'));assert pe.OPTIONAL_HEADER.ImageBase==0x600000
    kernel=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'));exports={s.name.decode() for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    imports={d.dll.decode():[s.name.decode() for s in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT}
    assert all(n.lower()=='kernel32.dll' and set(v)<=exports for n,v in imports.items())
    result=dict(previous)
    result.update(startup_payload=dict(path=str(out/'bootstrap.exe'),SHA256=launcher['exe_sha256']),
        bootstrap_source=str(source),bootstrap_source_SHA256=sha(source),bootstrap_build=launcher,bootstrap_imports=imports,
        owned_process_names=['b66msvc.exe'],consumer_byte_identical_to_R5=True,
        extra_files=previous['extra_files']+[dict(path='/B66MSVC.EXE',source=previous['executable'],SHA256=previous['exe_sha256'])],
        loader_diagnostics='Root B66L000..009.BIN:128bytes,FNV; native GetBinaryType,CreateProcess status,PID,wait and exit status; no overwriting earlier logs',
        new_host_consumer_binary_copy_created=False,admission='Consumer source and semantics unchanged; real launch and complete campaign still required')
    (out/'build.json').write_text(json.dumps(result,indent=2));print('NATIVE_LAUNCHER_BUILT_CONSUMER_REUSED',launcher['exe_sha256'],previous['exe_sha256'],flush=True)


if __name__=='__main__':main()
