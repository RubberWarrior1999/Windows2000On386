"""Revalidate an existing completed Windows counter capture; no new guest run."""
import json
from perf_storage_v59 import R,sha
from validate_dxt_windows_results_v62 import validate
OUT=R/'reports/performance-v61'
def main():
    base=R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency';path=base/'guest-log-protected-v58-r3.json';meta=json.loads((base/'instrumentation.json').read_text());doc=json.loads(path.read_text());old=json.loads((base/'validated-r3.json').read_text());bootpath=R/'reports/v62-dxt-windows-protected-am386-r3/result.json';boot=json.loads(bootpath.read_text())
    assert sha(path)==old['guest_log_sha256'] and sha(bootpath)==old['boot_result_sha256'];assert meta['source_sha256']==old['source_image_sha256'];result=validate(doc,meta,boot);assert result['frequency_qualified'],result['frequency_errors']
    cfg=(base/'vm-protected-v58/86box.cfg').read_text(encoding='utf-8-sig');assert __import__('hashlib').sha256(cfg.encode()).hexdigest()==old['configuration_sha256'];assert old['configuration_qualified']
    total=sum(result['consumer_deltas']);assert total==result['recognized_delta']+result['fallback_delta'];sites=[dict(site=item['site'],RVA=item['RVA'],calls=n) for item,n in zip(meta['consumers'],result['consumer_deltas'])]
    report=dict(status='REVALIDATED_FINITE_WINDOWS_COUNTER_WORKLOAD',source_capture_SHA256=sha(path),boot_result_SHA256=sha(bootpath),validator_SHA256=sha(R/'validate_dxt_windows_results_v62.py'),source_image_SHA256=meta['source_sha256'],CPU='am386-dx40',configuration_SHA256=old['configuration_sha256'],observed_helper_calls=total,recognized=result['recognized_delta'],fallback=result['fallback_delta'],created_objects=sum(result['created_objects']),sites=sites,scope='Finite single-thread DXT component workload only; no representative desktop/kernel frequency, rate per second, or per-consumer recognized/fallback cross-count.',cycles_saved_accumulated=None,reason_no_cycles='Requires cost measurements of the exact source, helper, CPU and observer contract; synthetic register PIT is not that cost.',kernel_counts_available=False,new_synthesis_site_counts_available=False,certificates_transferred=False,integration=False)
    (OUT/'dynamic-frequency.json').write_text(json.dumps(report,indent=2));print('REVALIDATED',total,'helper calls,',report['created_objects'],'objects,',sum(bool(s['calls']) for s in sites),'active consumer sites')
if __name__=='__main__':main()
