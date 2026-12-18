"""Preserve closed tests and assess observations without granting promotion."""
import gzip,hashlib,json
from perf_storage_v59 import R,OUT,sha,pack,compress_trace,locked_read
from recover_windows_v57x import FAT16
from inspect_sfc_init_forensics_v59 import examine

def main():
    target=OUT/'persistence/continuation-result.json';assert not target.exists()
    reboot=OUT/'windows/am386-source-aligned-reboots';progress=json.loads((reboot/'progress.json').read_text());assert progress['complete'] and len(progress['boots'])==3
    # Bind the final closed disk to the capture made before extracting PAGEFILE.
    last=reboot/'boot03';archive=json.loads((last/'disk-CAS.json').read_text());disk=reboot/'vm/disk.img'
    with locked_read(disk) as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==archive['SHA256']
        fs=FAT16(disk)
        try:pf=fs.content('/PAGEFILE.SYS')
        finally:fs.close()
    pg=last/'PAGEFILE.SYS.gz'
    if not pg.exists():
        with gzip.open(pg,'xb',compresslevel=1) as f:f.write(pf)
    assert gzip.decompress(pg.read_bytes())==pf
    diagnostics=[examine('trace_long',R/'reports/perf-v59-am386-sfc-trace-long',OUT/'windows/am386-sfc-trace-long/PAGEFILE.SYS.gz'),examine('source_aligned_boot03',R/'reports/perf-v59-am386-source-aligned-boot03',pg)]
    archives=[]
    for label,runtime in [('am386-sfc-trace-r2','perf-v59-am386-sfc-trace-r2-boot01'),('am386-sfc-trace-long','perf-v59-am386-sfc-trace-long')]:
        case=OUT/'windows'/label;result=R/'reports'/runtime/'result.json';assert json.loads(result.read_text())['stopped_snapshot'];manifest=case/'disk-CAS.json'
        if not manifest.exists():pack(case/'vm/disk.img',OUT/'storage/objects',manifest)
        assert sha(case/'vm/disk.img')==json.loads(manifest.read_text())['SHA256']
        ramarchive=case/'guest-ram.bin.gz';receipt=case/'RAM-archive.json'
        if not receipt.exists():receipt.write_text(json.dumps(compress_trace(R/'reports'/runtime/'guest-ram.bin',ramarchive),indent=2))
        archives.append(dict(case=label,disk_manifest_SHA256=sha(manifest),RAM_receipt_SHA256=sha(receipt),disk_retained=True))
    boots=[]
    for b in progress['boots']:
        fingerprint=R/'reports'/b['runtime']/'kernel-patch-fingerprints.json';fp=json.loads(fingerprint.read_text());assert fp['summary']['helper_matches']==497 and fp['summary']['helper_differences']==0
        boots.append(dict(boot=b['boot'],all_six_identities_preserved=b['before']==b['after'],kernel_persisted=b['kernel_persisted'],SFC_original=b['SFC_original'],classification=b['classification'],RAM_fingerprints=fp['summary'],fingerprint_SHA256=sha(fingerprint)))
    long=json.loads((OUT/'windows/am386-sfc-trace-long/final-disk.json').read_text());trace=json.loads((OUT/'windows/am386-sfc-trace-long/SFC-TRACE.json').read_text())
    report=dict(status='PARTIAL_PERSISTENCE_EVIDENCE_WRITER_UNRESOLVED',boots=boots,long_trace=dict(files=long['files'],functional_load_PASS='END V59 COMBINED LOAD PASS' in long['logs'].get('/B59LOAD.TXT',''),applications_PASS='END V59 APPLICATIONS PASS' in long['logs'].get('/B59APP.TXT',''),trace_header_readable=all(p['count'] is not None for p in trace['processes']) and bool(trace['processes']),sampling_budget_seconds=2370,guest_load_ms=300114,scope='Instrumented SFC, independent later boot. No A/B performance claim; no SFC correctness or persistence-solution certificate.'),diagnostic_initialization=diagnostics,archives=archives,remaining=['Identify actual writer with positive PID/TID and file-operation evidence on a control with SFC activation validated.','Explain trace SFC initialization state before trusting absence of target operations.','Validate native-SFC recovery-source alignment under a complete prolonged load and clean shutdown/restart cycles.','Close registry branches that could not be read and additional recovery-source paths if found.'],strict_changed=False,ISO_changed=False,global_file_protection_disabled=False,certified_space=0,reused_space=0,production_promoted=False)
    target.write_text(json.dumps(report,indent=2));print(json.dumps(dict(status=report['status'],boots=boots,long_trace=report['long_trace'],diagnostic_globals=[dict(label=d['label'],globals=d['globals']) for d in diagnostics]),indent=2))

if __name__=='__main__':main()
