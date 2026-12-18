"""Small disposable fixtures exercise the host copy safety contract."""
import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import guarded_clone_v58 as g
from investigate_boot_v58 import OUT
class Tests(unittest.TestCase):
    def setUp(self):
        self.dirs=[]
        for _ in range(2):
            d=tempfile.TemporaryDirectory(prefix='clone-regression-',dir=OUT/'windows');assert Path(d.name).resolve().is_relative_to((OUT/'windows').resolve());self.dirs.append(d)
        self.a,self.b=[Path(d.name) for d in self.dirs];(self.a/'vm').mkdir();(self.b/'vm').mkdir();self.source=self.a/'source.bin';self.source.write_bytes(bytes(range(256))*128);self.target=self.a/'vm/disk.img';self.donor=self.b/'vm/disk.img'
    def tearDown(self):
        for d in self.dirs:
            assert Path(d.name).resolve().is_relative_to((OUT/'windows').resolve());d.cleanup()
    def donor_record(self):
        self.donor.write_bytes(b'X'*self.source.stat().st_size)
        (self.b/'disposable-disk-evidence.json').write_text(json.dumps(dict(disk_path=str(self.donor),disk_sha256=hashlib.sha256(self.donor.read_bytes()).hexdigest(),disk_bytes=self.donor.stat().st_size,protected_checkpoint=False,ISO=False,strict_reference=False)))
    def test_readback_and_independence(self):
        expected=hashlib.sha256(self.source.read_bytes()).hexdigest();self.assertEqual(g.copy(self.source,self.target,reserve=0),expected);self.source.write_bytes(b'changed');self.assertEqual(hashlib.sha256(self.target.read_bytes()).hexdigest(),expected)
    def test_existing_target_not_overwritten(self):
        self.target.write_bytes(b'keep')
        with self.assertRaises(ValueError):g.copy(self.source,self.target,reserve=0)
        self.assertEqual(self.target.read_bytes(),b'keep')
    def test_same_source_rejected(self):
        original=self.source.read_bytes()
        with self.assertRaises(ValueError):g.copy(self.source,self.source,reserve=0)
        self.assertEqual(self.source.read_bytes(),original)
    def test_space_drop_removes_new_partial(self):
        original=self.source.read_bytes()
        with patch.object(g.shutil,'disk_usage',side_effect=[SimpleNamespace(free=1<<40),SimpleNamespace(free=0)]):
            with self.assertRaises(OSError):g.copy(self.source,self.target,reserve=0)
        self.assertFalse(self.target.exists());self.assertEqual(self.source.read_bytes(),original)
    def test_reused_abort_is_marked_invalid(self):
        self.donor_record();original=self.source.read_bytes()
        with patch.object(g.shutil,'disk_usage',side_effect=[SimpleNamespace(free=1<<40),SimpleNamespace(free=0)]):
            with self.assertRaises(OSError):g.copy(self.source,self.target,reserve=0,reuse_from=self.donor)
        self.assertTrue((self.target.parent/'INVALID-INCOMPLETE-COPY.txt').exists());self.assertEqual(self.source.read_bytes(),original);self.assertFalse(self.donor.exists())
    def test_stale_donor_rejected_without_move(self):
        self.donor_record();self.donor.write_bytes(b'Y'*self.donor.stat().st_size)
        with self.assertRaises(AssertionError):g.copy(self.source,self.target,reserve=0,reuse_from=self.donor)
        self.assertTrue(self.donor.exists());self.assertFalse(self.target.exists())
if __name__=='__main__':unittest.main(verbosity=2)
