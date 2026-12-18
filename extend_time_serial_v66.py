"""Independent serial evidence while baseline native threading is investigated.

Serial COMPLETE is explicitly insufficient for the full admission gate.
"""
from v66_common import *

def main():
    path=R/'native_time_probe_r2_v66.c';old=path.read_text();folder=O/'Windows/native-Time-r2';(folder/'source-before-serial.c').write_text(old);text=old
    edits=[('static DWORD notify_suppressed;','static DWORD notify_suppressed,serial_only;'),('notify_suppressed=contains(GetCommandLineA(),"--notnotify");rootpath(logpath,notify_suppressed?"RTL66N2.TXT":"RTL66R2.TXT");','notify_suppressed=contains(GetCommandLineA(),"--notnotify");serial_only=contains(GetCommandLineA(),"--serial");rootpath(logpath,serial_only?"RTL66S2.TXT":notify_suppressed?"RTL66N2.TXT":"RTL66R2.TXT");'),('if(!thread_probe("HOST_BEFORE_ALIAS"))','if(!serial_only&&!thread_probe("HOST_BEFORE_ALIAS"))'),('if(!thread_probe("AFTER_ALIAS_BIND"))','if(!serial_only&&!thread_probe("AFTER_ALIAS_BIND"))'),('if(!thread_probe("AFTER_FAULT_COW"))','if(serial_only){line("SERIAL_ONLY_NO_CONCURRENCY_OR_HARDWARE_BREAKPOINT_CERTIFICATE",1);perf_tests();if(!failures)stepping_tests();goto restore;}if(!thread_probe("AFTER_FAULT_COW"))')]
    for a,b in edits:assert text.count(a)==1,a;text=text.replace(a,b)
    path.write_text(text);save('Windows/native-Time-r2/serial-plan.json',dict(source_SHA256=sha(path),previous_source_SHA256=hashlib.sha256(old.encode()).hexdigest(),purpose='Obtain independent serial timing/debug evidence even if original Windows threading baseline fails',can_close_full_admission=False,threading_and_hardware_debug_requirements_retained=True))
    import build_native_time_v66 as B
    B.FOLDER=folder;B.SOURCE_C=path;B.build();B.abi();print('NativeR2 normal/notification/serial contexts compiled, ABI8 calls PASS',flush=True)

if __name__=='__main__':main()
