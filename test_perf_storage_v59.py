import json,tempfile,unittest
from pathlib import Path
import perf_storage_v59 as S

class Tests(unittest.TestCase):
    def setUp(self):
        S.OUT.mkdir(parents=True,exist_ok=True);self.tmp=tempfile.TemporaryDirectory(dir=S.OUT,prefix='storage-regression-');self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def prepared(self):
        p=self.root/'source';p.write_bytes(b'A'*S.BLOCK+bytes(S.BLOCK)+b'A'*S.BLOCK+b'end');m=self.root/'manifest.json';S.pack(p,self.root/'objects',m,S.sha(p));return p,m
    def test_sparse_roundtrip_and_dedup(self):
        p,m=self.prepared();r=S.materialize(m,self.root/'clone');self.assertEqual(S.sha(p),r['SHA256']);self.assertEqual(len(list((self.root/'objects').glob('*.gz'))),2);self.assertLess(r['allocated_bytes'],r['logical_bytes']);self.assertEqual(p.read_bytes(),(self.root/'clone').read_bytes())
    def test_corruption_never_publishes_clone(self):
        p,m=self.prepared();next((self.root/'objects').glob('*.gz')).write_bytes(b'bad')
        with self.assertRaises(Exception):S.materialize(m,self.root/'clone')
        self.assertFalse((self.root/'clone').exists());self.assertFalse((self.root/'clone.unverified').exists());self.assertTrue(p.exists())
    def test_existing_destination_preserved(self):
        p,m=self.prepared();q=self.root/'clone';q.write_bytes(b'keep')
        with self.assertRaises(AssertionError):S.materialize(m,q)
        self.assertEqual(q.read_bytes(),b'keep')
    def test_source_identity_rejected(self):
        p=self.root/'source';p.write_bytes(b'wrong')
        with self.assertRaises(AssertionError):S.pack(p,self.root/'objects',self.root/'m.json','0'*64)
        self.assertFalse((self.root/'m.json').exists())
    def test_trace_keeps_full_records(self):
        p=self.root/'events';p.write_bytes(b'{"event":"fault"}\n'*500);r=S.compress_trace(p,self.root/'events.gz');self.assertTrue(r['roundtrip_verified']);self.assertTrue(p.exists());self.assertEqual(r['reclaimed_bytes'],0)

if __name__=='__main__':unittest.main()
