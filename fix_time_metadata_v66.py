"""Repair hard-coded metadata destinations; retained executables are unchanged."""
from v66_common import *
import build_native_time_v66 as B

def main():
    first=O/'Windows/native-Time';second=O/'Windows/native-Time-r2';meta=read(first/'build.json');abi=read(first/'compiled-ABI.json');assert Path(meta['executable'])==second/'RTL66.EXE';assert meta['executable_SHA256']==abi['executable_SHA256']==sha(second/'RTL66.EXE')
    save('Windows/native-Time-r2/build.json',meta);save('Windows/native-Time-r2/compiled-ABI.json',abi)
    old=dict(meta);exe=first/'RTL66.EXE';pe=B.A.D.pefile.PE(str(exe));old.update(source_C_SHA256=sha(R/'native_time_probe_v66.c'),executable=str(exe),executable_SHA256=sha(exe),generated_header_SHA256=sha(first/'native_time_vectors_v66.h'),imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT},metadata_reconstructed=True,reason='R2 builder originally wrote metadata to fixed R1 directory; source/header/executables retained separately. R1 identity reconstructed from retained artifacts; exact R1 ABI rerun; no executable rebuilt.')
    assert old['executable_SHA256']==next(row['SHA256'] for row in read(O/'Windows/native-batch/installation.json')['files'] if row['path'].endswith('/RTL66.EXE'))
    save('Windows/native-Time/build.json',old);B.FOLDER=first;B.abi();save('Windows/native-Time-r2/metadata-repair.json',dict(R1_executable_SHA256=old['executable_SHA256'],R2_executable_SHA256=meta['executable_SHA256'],executables_modified=False,native_logs_modified=False,metadata_R2_relocated_with_SHA_verification=True,R1_ABI_reexecuted=True,builder_metadata_destination_now_relative_to_selected_folder=True))
    print('Metadata scopes fixed; actual R1/R2 binary hashes and R1 ABI checked',flush=True)

if __name__=='__main__':main()
