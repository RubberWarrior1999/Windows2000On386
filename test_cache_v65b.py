import unittest,tempfile,time,json
from dxt_v65 import dependency
from contract_cache_v65b import TransactionCache
from contract_library_v64 import canonical,digest
class Cache(unittest.TestCase):
    def test_pending_work_does_not_hold_writer_lock(self):
        z=dependency('z3')
        with tempfile.TemporaryDirectory() as tmp:
            a=TransactionCache(tmp,z);b=TransactionCache(tmp,z)
            a.query(z.BoolVal(True),dict(test='same request'));self.assertFalse(a.db.in_transaction)
            b.query(z.BoolVal(True),dict(test='same request'));b.flush();a.flush()
            self.assertEqual(a.db.execute('PRAGMA integrity_check').fetchone()[0],'ok');self.assertTrue(a.query(z.BoolVal(True),dict(test='same request'))['reused']);a.db.close();b.db.close()
    def test_conflict_rolls_back_batch(self):
        z=dependency('z3')
        with tempfile.TemporaryDirectory() as tmp:
            a=TransactionCache(tmp,z);answer=a.query(z.BoolVal(True),dict(fixture='injected contradictory cache record'))
            record={k:v for k,v in answer.items() if k not in ('key','reused')};record['status']='unsat';raw=canonical(record)
            b=TransactionCache(tmp,z);b.db.execute('INSERT INTO proof VALUES (?,?,?)',(answer['key'],digest(raw),raw));b.db.commit()
            with self.assertRaises(ValueError):a.flush()
            self.assertFalse(a.db.in_transaction);self.assertEqual(b.db.execute('SELECT COUNT(*) FROM proof').fetchone()[0],1);a.db.close();b.db.close()
if __name__=='__main__':unittest.main()
