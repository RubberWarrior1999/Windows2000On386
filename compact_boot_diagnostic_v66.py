"""Lossless compaction of the closed static CPU-reference dump only."""
import gzip,hashlib,json
from storage_budget_v66 import OUT

def main():
    root=(OUT/'original-boot').resolve();source=root/'historical-cpu-references.json';target=source.with_suffix('.json.gz');journal=root/'diagnostic-compaction.json';assert source.resolve().parent==root and source.is_file() and not target.exists() and not journal.exists();raw=source.read_bytes();packed=gzip.compress(raw,compresslevel=6);target.write_bytes(packed);assert gzip.decompress(target.read_bytes())==raw
    record=dict(original=str(source),original_bytes=len(raw),original_SHA256=hashlib.sha256(raw).hexdigest(),archive=str(target),archive_bytes=len(packed),archive_SHA256=hashlib.sha256(packed).hexdigest(),roundtrip_verified=True,lossless_evidence_retained=True);journal.write_text(json.dumps(record,indent=2));source.unlink();print(json.dumps(record,indent=2))

if __name__=='__main__':main()
