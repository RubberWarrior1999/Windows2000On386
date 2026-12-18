"""Use the retained PFN ownership reader without writing in the v60 namespace."""
import inspect
import decode_owned_trace_v60 as prior
source=inspect.getsource(prior.main).replace("R/'reports/performance-v60'","R/'reports/performance-v62'")
exec(compile(source,'v62-qualified-owned-reader','exec'),prior.__dict__)
if __name__=='__main__':prior.main()
