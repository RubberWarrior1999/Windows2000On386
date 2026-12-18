"""Read archived FAT files directly from verified CAS, without a full RAW replay."""
import gzip
import hashlib
import json
import struct
import sys
from collections import OrderedDict
from pathlib import Path
from recover_windows_v57x import FAT16
from v67_common import OUT, STORE, sha


class CASReader:
    def __init__(self, manifest):
        self.record = json.loads(Path(manifest).read_text())
        self.store = Path(self.record['objects']).resolve()
        assert self.store == (STORE/'storage/objects').resolve()
        assert self.record['schema'] == 1
        self.block = self.record['block_bytes']
        assert self.block == 1 << 20
        self.rows = self.record['chunks']
        assert sum(r['bytes'] for r in self.rows) == self.record['bytes']
        assert all(r['bytes'] == self.block for r in self.rows[:-1])
        self.cache = OrderedDict()
        self.position = 0
        self.verified = set()

    def chunk(self, index):
        if index not in self.cache:
            row = self.rows[index]
            digest = row['SHA256']
            assert len(digest) == 64 and all(c in '0123456789abcdef' for c in digest)
            data = bytes(row['bytes']) if row['zero'] else gzip.decompress((self.store/(digest+'.gz')).read_bytes())
            assert len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == digest
            self.cache[index] = data
            self.verified.add(index)
            if len(self.cache) > 2:
                self.cache.popitem(last=False)
        self.cache.move_to_end(index)
        return self.cache[index]

    def seek(self, offset, whence=0):
        assert whence in [0, 1, 2]
        self.position = offset + (0 if whence == 0 else self.position if whence == 1 else self.record['bytes'])
        assert self.position >= 0
        return self.position

    def read(self, n=-1):
        end = self.record['bytes'] if n < 0 else min(self.record['bytes'], self.position+n)
        result = bytearray()
        while self.position < end:
            index, offset = divmod(self.position, self.block)
            data = self.chunk(index)
            take = min(end-self.position, len(data)-offset)
            assert take > 0
            result.extend(data[offset:offset+take])
            self.position += take
        return bytes(result)

    def close(self):
        self.cache.clear()


class ArchivedFAT(FAT16):
    def __init__(self, reader):
        self.f = reader
        self.path = Path('<read-only-CAS>')
        m = self.read(0, 512)
        assert m[510:512] == b'\x55\xaa'
        self.base = struct.unpack_from('<I', m, 454)[0]*512
        b = self.read(self.base, 512)
        self.bps = struct.unpack_from('<H', b, 11)[0]
        self.spc, self.res = b[13], struct.unpack_from('<H', b, 14)[0]
        self.nf, self.entries = b[16], struct.unpack_from('<H', b, 17)[0]
        self.spf = struct.unpack_from('<H', b, 22)[0]
        assert self.bps == 512 and self.spc and self.spf and self.nf == 2
        self.fat = self.read(self.base+self.res*self.bps, self.spf*self.bps)
        self.rootat = self.base+(self.res+self.nf*self.spf)*self.bps
        self.dataat = self.rootat+((self.entries*32+self.bps-1)//self.bps)*self.bps
        self.files = {}
        self.walk(self.read(self.rootat, self.entries*32), self.rootat)


def main(label):
    assert label.replace('-', '').isalnum()
    archive_path = OUT/'slot-archives'/(label+'.json')
    archive = json.loads(archive_path.read_text())
    assert archive['roundtrip_verified']
    manifest = Path(archive['manifest'])
    assert sha(manifest) == archive['manifest_SHA256']
    reader = CASReader(manifest)
    assert reader.record['SHA256'] == archive['disk_SHA256']
    fs = ArchivedFAT(reader)
    try:
        hashes = {name: hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+name)).hexdigest()
                  for name in ['KERNEL32.DLL', 'CRYPT32.DLL', 'MSVCRT.DLL']}
        expected = dict(zip(hashes, [
            'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6',
            'a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8',
            '0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3']))
        result = dict(archive=str(archive_path), archive_SHA256=sha(archive_path),
                      disk_SHA256=archive['disk_SHA256'], file_hashes=hashes,
                      system_DLLs_unchanged=hashes == expected,
                      CAS_chunks_verified_on_read=len(reader.verified),
                      full_stream_verified_by_prior_archive=True,
                      additional_RAW_created=False, cache_limit_bytes=2 << 20)
    finally:
        fs.close()
    target = OUT/'slot-archives'/(label+'-DLL-check.json')
    target.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    assert result['system_DLLs_unchanged']
    return result


if __name__ == '__main__':
    main(sys.argv[1])
