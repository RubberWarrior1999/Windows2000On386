"""ROM-derived CMOS checksums, written only to a new compact candidate."""
import json
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT


def main():
    table=json.loads((OUT/'CMOS/checksum-table.json').read_text())
    source=R/'reports/performance-v59/windows/v65r2-consumer-b7/vm/nvr/486sp3g.nvr'
    raw=source.read_bytes();candidate=bytearray(raw);checks=[]
    for entry in table['entries']:
        lo,hi,dest=(entry[k] for k in ('start','end','destination'))
        expected=sum(candidate[lo:hi+1])&65535;stored=int.from_bytes(candidate[dest:dest+2],'big')
        checks.append(dict(**entry,before=stored,expected=expected,passed_before=stored==expected))
        candidate[dest:dest+2]=expected.to_bytes(2,'big')
    for entry in table['entries']:
        lo,hi,dest=(entry[k] for k in ('start','end','destination'))
        assert int.from_bytes(candidate[dest:dest+2],'big')==sum(candidate[lo:hi+1])&65535
    out=OUT/'CMOS/486sp3g-four-checksums.nvr';assert not out.exists();out.write_bytes(candidate)
    receipt=dict(source=str(source),source_SHA256=sha(source),candidate=str(out),candidate_SHA256=sha(out),
        source_unchanged=True,ROM_SHA256=table['ROM_SHA256'],checks=checks,
        changed_offsets=[i for i,(a,b) in enumerate(zip(raw,candidate)) if a!=b],
        static_checks_passed=True,boot_validated=False)
    (OUT/'CMOS/repair-receipt.json').write_text(json.dumps(receipt,indent=2));print(json.dumps(receipt,indent=2))


if __name__=='__main__':main()
