import shutil,sys
from dxt_v65 import *
def main():
    import dxt_reachability_v64 as work
    folder=O/'reachability';folder.mkdir(exist_ok=True)
    for p in (V64/'reachability').glob('*.json'):
        dest=folder/p.name
        if not dest.exists():shutil.copyfile(p,dest)
    work.OUT=O;work.put=save;sys.argv=['dxt_reachability_v64.py','--budget','512000'];work.main()
    result=read(folder/'summary.json');update('CFG-resume','partial',dict(budget=result['budget'],coverage=result['coverage']),['Indirect entries and pointer-root hypotheses not automatically certified'])
if __name__=='__main__':main()
