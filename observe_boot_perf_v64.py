"""New output destinations; retain the existing exact-NT5 readers and strict policy."""
import inspect,json,shutil,sys
from perf_storage_v59 import R
import observe_boot_perf_v63 as before
import observe_paged_vga_perf_v63 as paged
import attest_owned_boot_perf_v63 as attest

def main(trial):
    label='perf-v64-profile-b'+str(trial);runtime=R/'reports'/label;source=R/'reports/performance-v64'/('profile-workload' if trial==1 else 'profile-workload-r2');runtime.mkdir(exist_ok=False)
    for name in ['result.json','guest-ram.bin']:shutil.copyfile(source/name,runtime/name)
    for module,name in [(before,'observe'),(paged,'main'),(attest,'main')]:
        code=inspect.getsource(getattr(module,name)).replace('perf-v63-','perf-v64-').replace('reports/performance-v63','reports/performance-v64');scope=dict(module.__dict__);exec(compile(code,'v64-exact-NT5-read-only-observations','exec'),scope);scope[name](label)
if __name__=='__main__':main(int(sys.argv[1]))
