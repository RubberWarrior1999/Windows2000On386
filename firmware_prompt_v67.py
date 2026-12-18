"""Recognize a recorded pre-OS F1 prompt; never send keys or control a VM."""
import gzip
import hashlib
import json
from pathlib import Path


def inspect(case,now=None):
    case=Path(case);path=case/'historical-watch.jsonl'
    if not path.exists():return None
    with path.open('rb') as f:
        f.seek(0,2);size=f.tell();f.seek(max(0,size-32768));raw=f.read()
    lines=raw.splitlines()
    rows=[]
    for line in lines:
        try:rows.append(json.loads(line))
        except (ValueError,UnicodeDecodeError):continue
    if not rows:return None
    latest=rows[-1]
    if now is not None and not 0<=now-latest['unix']<20:return None
    if latest['CR0']&0x80000000 or latest['CS_selector']!=0xf000:return None
    digest=latest['VRAM_SHA256'];frame=None
    for r in reversed(rows):
        if r.get('VRAM_archive') and r['VRAM_SHA256']==digest:
            frame=Path(r['VRAM_archive']);break
    if frame is None:
        # Repeated unchanged frames are not duplicated in the archive.
        for candidate in sorted(case.glob('watch-*.VRAM.gz'),key=lambda p:p.stat().st_mtime,reverse=True):
            data=gzip.decompress(candidate.read_bytes())
            if hashlib.sha256(data).hexdigest()==digest:frame=candidate;break
    if frame is None or not frame.resolve().is_relative_to(case.resolve()):return None
    data=gzip.decompress(frame.read_bytes());assert len(data)==0x40000 and hashlib.sha256(data).hexdigest()==digest
    text=[''.join(chr(data[8*(y*80+x)]) if 32<=data[8*(y*80+x)]<127 else ' ' for x in range(80)).rstrip() for y in range(25)]
    if 'CMOS checksum error - Defaults loaded' not in text:return None
    if not any('Press F1 to continue' in s for s in text):return None
    return dict(status='PRE_OS_FIRMWARE_PROMPT',source=str(frame),VRAM_SHA256=digest,
                observed_unix=latest['unix'],CR0=latest['CR0'],CS_selector=latest['CS_selector'],
                lines=text,Windows_kernel_or_timer_test_executed=False)
