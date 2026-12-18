"""Retained session VGA observer, current closed cases, new output namespace."""
import inspect,sys
import inspect_vga_sessions_v58 as prior
source=inspect.getsource(prior.main).replace("disk=OUT/'windows'/label.removeprefix('v58-')/'vm/disk.img'","disk=R/'reports/performance-v59/windows'/label.removeprefix('perf-')/'vm/disk.img'")
prior.OUT=prior.R/'reports/performance-v62';exec(compile(source,'v62-retained-session-VGA-reader','exec'),prior.__dict__)
if __name__=='__main__':prior.main(sys.argv[1])
