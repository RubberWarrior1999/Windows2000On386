"""Freeze reusable v26 budgets/cache/search and v27 resource leases, no project certificates."""
import hashlib,json,shutil
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';DEST=O/'infrastructure';DEST.mkdir(exist_ok=True)
def main():
    roots={26:R.parent/'server2003-partial-superopt-v26',27:R.parent/'server2003-heterogeneous-v27'}
    files=[(26,'shared/search_profiles.py'),(26,'shared/adaptive_budget.py'),(26,'shared/content_cache.py'),(26,'shared/progressive_search.py'),(27,'host_resources.py')]
    records=[]
    for revision,name in files:
        source=roots[revision]/name;target=DEST/Path(name).name;raw=source.read_bytes()
        if target.exists():assert target.read_bytes()==raw
        else:target.write_bytes(raw)
        records.append(dict(revision=revision,source=str(source),target=str(target),sha256=hashlib.sha256(raw).hexdigest()))
    # host_resources uses its own shared.search_profiles namespace.
    (DEST/'shared').mkdir(exist_ok=True);shutil.copyfile(DEST/'search_profiles.py',DEST/'shared/search_profiles.py')
    (O/'infrastructure-provenance.json').write_text(json.dumps(dict(files=records,foreign_offsets_imported=False,foreign_costs_imported=False,foreign_certificates_imported=False,
        resource_lease_database=str(R.parent/'superopt-host-resources-v27.sqlite')),indent=2))
    print('V26/V27 INFRASTRUCTURE FROZEN',len(records),'modules;budgets, resumable affine search, CAS and cooperative leases')
if __name__=='__main__':main()
