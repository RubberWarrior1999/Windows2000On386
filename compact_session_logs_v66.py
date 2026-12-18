"""Lossless compression of explicitly closed session logs, never active logs."""
import gzip,hashlib,json
from perf_storage_v59 import R,sha,locked_read
from storage_budget_v66 import OUT,admit,sample


def main():
    admit(16<<20,'small');receipt=OUT/'closed-log-compression.json';assert not receipt.exists();rows=[]
    names=['io-diagnostic/run02/86box.log','io-diagnostic/run03/86box.log','msvcrt-integration-r2/run02/86box.log']
    for name in names:
        source=(OUT/name).resolve();assert source.is_relative_to(OUT.resolve()) and source.is_file()
        target=source.with_name(source.name+'.gz');assert not target.exists()
        h=hashlib.sha256();n=0
        with locked_read(source) as original,gzip.open(target,'xb',compresslevel=1) as packed:
            while block:=original.read(1<<20):h.update(block);n+=len(block);packed.write(block)
        check=hashlib.sha256();size=0
        with gzip.open(target,'rb') as packed:
            while block:=packed.read(1<<20):check.update(block);size+=len(block)
        assert check.hexdigest()==h.hexdigest()==sha(source) and size==n
        rows.append(dict(source=str(source),original_SHA256=h.hexdigest(),original_bytes=n,compressed=str(target),compressed_SHA256=sha(target),compressed_bytes=target.stat().st_size,roundtrip_verified=True))
        # Exact own closed trace only; no recursive delete and no unique bytes lost.
        source.unlink()
    receipt.write_text(json.dumps(dict(lossless=True,records=rows,bytes_released=sum(x['original_bytes']-x['compressed_bytes'] for x in rows)),indent=2))
    sample('closed logs compressed with SHA256 roundtrip',full=True);print('CLOSED_TRACE_BYTES_RELEASED',sum(x['original_bytes']-x['compressed_bytes'] for x in rows),flush=True)


if __name__=='__main__':main()
