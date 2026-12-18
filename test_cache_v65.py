import unittest,tempfile,concurrent.futures
from dxt_v65 import dependency
from contract_cache_v65 import TransactionCache
from contract_library_v64 import ProofCache
from lane_search_v65 import search
from research_dxt_lanes_v63 import sequence,L

def writer(args):
    path,n=args;z=dependency('z3');cache=TransactionCache(path,z)
    for i in range(8):
        r=cache.query(z.BoolVal(i%2==0),dict(shared=i),3000);assert r['status']==('sat' if i%2==0 else 'unsat');cache.flush()
    cache.db.close();return True

class Cache(unittest.TestCase):
    def test_persist_and_v64_identity(self):
        z=dependency('z3');x=z.BitVec('x',32)
        with tempfile.TemporaryDirectory() as tmp:
            a=ProofCache(tmp+'/old',z);b=TransactionCache(tmp+'/new',z)
            for f in (z.BoolVal(True),z.BoolVal(False),x+1==0):
                p=a.query(f,{'image':'fixture'});q=b.query(f,{'image':'fixture'});self.assertEqual(p['key'],q['key']);self.assertEqual(p['status'],q['status'])
            b.flush();b.db.close();c=TransactionCache(tmp+'/new',z);self.assertTrue(c.query(x+1==0,{'image':'fixture'})['reused']);self.assertEqual(c.metrics['solved'],0);c.db.close()
    def test_windows_concurrent_transactions(self):
        with tempfile.TemporaryDirectory() as tmp:
            with concurrent.futures.ProcessPoolExecutor(max_workers=4) as pool:self.assertTrue(all(pool.map(writer,[(tmp,i) for i in range(8)])))
            z=dependency('z3');c=TransactionCache(tmp,z);self.assertEqual(c.db.execute('PRAGMA integrity_check').fetchone()[0],'ok');c.db.close()
    def test_search_exact_order_budget_and_semantics(self):
        for mode in (16,32):
            for text in ([('mov','edx','eax'),('mov','eax','ecx'),('mov','ecx','edx')],[('mov','dx','ax'),('mov','al','cl'),('mov','cl','dl')]):
                original=sequence(text,mode);regs=['eax','ecx','edx','ax','cx','dx','al','cl','dl','ah','ch','dh']
                a=L.search(original,regs,mode,max_states=4000);b=search(original,regs,mode,max_states=4000);self.assertEqual(a,b)
if __name__=='__main__':unittest.main()
